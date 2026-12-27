import signal
import socket
import subprocess
import traceback
import unittest
from concurrent.futures import Future
from pathlib import Path
from unittest import mock

from network import run
from network import runtime as RUNTIME


ROOT = Path(__file__).resolve().parents[1]


class ControlPortTest(unittest.TestCase):
    def test_port_is_open_only_after_listen(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            self.assertFalse(RUNTIME.tcp_port_open(port))
            listener.listen()
            self.assertTrue(RUNTIME.tcp_port_open(port))

    def test_probe_errors_are_not_treated_as_closed_ports(self):
        with mock.patch.object(socket, "socket") as factory:
            connection = factory.return_value.__enter__.return_value
            for error in (TimeoutError("timed out"), PermissionError("denied")):
                with self.subTest(error=error):
                    connection.connect.side_effect = error
                    with self.assertRaises(type(error)):
                        RUNTIME.tcp_port_open(50052)


class RuntimeStartupTest(unittest.TestCase):
    def setUp(self):
        self.runtime = RUNTIME.LearningSwitchRuntime(ROOT)
        self.network = mock.Mock()
        self.network.hosts = {
            f"h{i}": mock.Mock(interfaces={f"h{i}-eth0": f"10.0.0.{i}/24"})
            for i in range(1, 5)
        }
        self.bmv2 = self.network.switch.return_value.bmv2
        self.bmv2.pid = 123
        self.bmv2.returncode.return_value = None
        self.create = self.enterContext(
            mock.patch.object(RUNTIME, "create_network", return_value=self.network)
        )
        for check, result in (
            ("process_marker", None),
            ("existing_interfaces", []),
            ("existing_namespaces", []),
            ("tcp_port_open", False),
        ):
            self.enterContext(mock.patch.object(RUNTIME, check, return_value=result))
        self.enterContext(mock.patch.object(RUNTIME.os, "geteuid", return_value=0))
        self.runtime.controller_binary = Path(__file__)
        self.addCleanup(self.runtime.stop)

    def test_existing_resources_prevent_startup(self):
        for check, value, message in (
            ("existing_interfaces", ["s1-eth1"], "s1-eth1"),
            ("existing_namespaces", ["h4"], "h4"),
            ("tcp_port_open", True, "50052"),
        ):
            with self.subTest(check=check), mock.patch.object(
                RUNTIME, check, return_value=value
            ):
                runtime = RUNTIME.LearningSwitchRuntime(ROOT, controller_binary=__file__)
                with self.assertRaisesRegex(RuntimeError, message):
                    runtime.start()
                self.assertTrue(runtime.cleanup_complete)
                self.assertFalse(runtime.runtime_dir.exists())
        self.create.assert_not_called()
        self.network.stop.assert_not_called()

    def test_control_port_check_failure_prevents_startup(self):
        RUNTIME.tcp_port_open.side_effect = [False, PermissionError("denied")]
        with self.assertRaisesRegex(RuntimeError, "control port 9091: denied"):
            self.runtime.start()

        self.create.assert_not_called()
        self.assertTrue(self.runtime.cleanup_complete)
        self.assertFalse(self.runtime.runtime_dir.exists())

    def test_network_start_failure_checks_ports_before_reporting_cleanup(self):
        self.network.is_running = False
        error = RuntimeError("switch readiness failed")
        self.network.start.side_effect = error
        (self.runtime.runtime_dir / "s1.log").write_text("Thrift bind failed\n")

        def port_open(port):
            return self.network.start.called and port == 9091

        with (
            mock.patch.object(RUNTIME, "tcp_port_open", side_effect=port_open),
            mock.patch.object(
                RUNTIME, "wait_until", side_effect=lambda check, timeout: check()
            ),
            self.assertRaisesRegex(RuntimeError, "switch readiness failed") as raised,
        ):
            self.runtime.start()

        self.assertIs(raised.exception.__cause__, error)
        self.assertIn("control ports remain open: [9091]", str(raised.exception))
        self.assertEqual(str(raised.exception).count("Thrift bind failed"), 1)
        self.assertIsNone(self.runtime.bmv2)
        self.assertFalse(self.runtime.cleanup_complete)
        self.assertFalse(self.runtime.runtime_dir.exists())
        self.runtime.stop()
        self.assertTrue(self.runtime.cleanup_complete)

    def test_interrupted_startup_wait_still_tracks_the_switch_process(self):
        marker = (self.bmv2.pid, "start")
        RUNTIME.process_marker.return_value = marker
        with (
            mock.patch.object(Future, "result", side_effect=KeyboardInterrupt),
            mock.patch.object(RUNTIME, "process_is_alive", return_value=False) as alive,
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.runtime.start()

        self.network.start.assert_called_once_with()
        self.network.stop.assert_called_once_with()
        alive.assert_called_once_with(marker)
        self.assertTrue(self.runtime.cleanup_complete)

    def test_unreadable_switch_log_preserves_startup_error_and_cleanup(self):
        error = RuntimeError("network startup failed")
        self.network.start.side_effect = error
        (self.runtime.runtime_dir / "s1.log").mkdir()

        with self.assertRaisesRegex(RuntimeError, "network startup failed") as raised:
            self.runtime.start()

        self.assertIs(raised.exception.__cause__, error)
        self.assertIn("cannot read s1.log", str(raised.exception))
        self.network.stop.assert_called_once_with()
        self.assertTrue(self.runtime.cleanup_complete)
        self.assertFalse(self.runtime.runtime_dir.exists())

    def test_unreadable_controller_log_fails_readiness_and_keeps_switch_log(self):
        (self.runtime.runtime_dir / "controller.log").mkdir()
        (self.runtime.runtime_dir / "s1.log").write_text("switch started\n")
        self.runtime.controller = mock.Mock(returncode=0)
        self.runtime.controller.poll.return_value = None

        with mock.patch.object(self.runtime, "_start_controller"):
            with self.assertRaisesRegex(RuntimeError, "controller.log") as raised:
                self.runtime.start()

        self.assertIsInstance(raised.exception.__cause__, IsADirectoryError)
        self.assertIn("switch started", str(raised.exception))
        self.assertFalse(self.runtime.controller_was_ready)
        self.runtime.controller.terminate.assert_called_once_with()
        self.network.stop.assert_called_once_with()
        self.assertTrue(self.runtime.cleanup_complete)

    def test_failed_rollback_preserves_controller_startup_log(self):
        (self.runtime.runtime_dir / "controller.log").write_text("missing pipeline\n")
        self.runtime.controller = mock.Mock(returncode=1)
        self.runtime.controller.poll.return_value = 1
        self.network.stop.side_effect = [RuntimeError("busy namespace"), None]

        with (
            mock.patch.object(self.runtime, "_start_controller"),
            self.assertRaisesRegex(
                RuntimeError, "controller exited with status 1"
            ) as raised,
        ):
            self.runtime.start()

        message = str(raised.exception)
        self.assertIn("runtime cleanup failed: stop P4Net: busy namespace", message)
        self.assertEqual(message.count("missing pipeline"), 1)
        self.assertFalse(self.runtime.runtime_dir.exists())
        self.assertFalse(self.runtime.cleanup_complete)
        self.runtime.stop()
        self.assertTrue(self.runtime.cleanup_complete)

    def test_exit_detected_during_rollback_includes_controller_log_once(self):
        (self.runtime.runtime_dir / "controller.log").write_text("controller ready\n")
        self.runtime.controller = mock.Mock(returncode=17)
        self.runtime.controller.poll.side_effect = (
            lambda: 17 if self.runtime.controller_was_ready else None
        )
        with (
            mock.patch.object(self.runtime, "_start_controller"),
            mock.patch.object(
                self.runtime, "query", side_effect=RuntimeError("query failed")
            ),
            self.assertRaisesRegex(RuntimeError, "query failed") as raised,
        ):
            self.runtime.start()

        message = str(raised.exception)
        self.assertIn("controller exited unexpectedly with status 17", message)
        self.assertEqual(message.count("controller ready"), 1)
        self.assertTrue(self.runtime.cleanup_complete)

    def test_host_setup_errors_abort_startup_with_command_output(self):
        host = self.network.hosts["h2"]
        host.name = "h2"
        for program in ("ip", "ethtool", "sysctl"):
            with self.subTest(program=program):
                runtime = RUNTIME.LearningSwitchRuntime(
                    ROOT, controller_binary=__file__
                )
                self.addCleanup(runtime.stop)

                def fail_command(argv, *, capture_output=False):
                    if argv[0] == program:
                        stderr = b"device unavailable\n" if capture_output else None
                        raise subprocess.CalledProcessError(2, argv, stderr=stderr)

                with (
                    mock.patch.object(host, "exec", side_effect=fail_command),
                    mock.patch.object(runtime, "_start_controller") as start,
                    self.assertRaises(RuntimeError) as raised,
                ):
                    runtime.start()

                message = str(raised.exception)
                self.assertIn("h2", message)
                self.assertIn(program, message)
                self.assertIn("status 2", message)
                self.assertIn("device unavailable", message)
                start.assert_not_called()
                self.assertTrue(runtime.cleanup_complete)
                self.assertFalse(runtime.runtime_dir.exists())

    def test_link_activation_error_reports_stdout_when_stderr_is_empty(self):
        self.runtime.network = self.network
        host = self.network.hosts["h2"]
        host.name = "h2"
        error = subprocess.CalledProcessError(1, ["ip"], output=b"link setup failed\n")
        host.exec.side_effect = error

        with (
            mock.patch.object(self.runtime, "ensure_running"),
            self.assertRaisesRegex(RuntimeError, "link setup failed") as raised,
        ):
            self.runtime.enable_links()

        self.assertIs(raised.exception.__cause__, error)
        self.assertFalse(self.runtime.links_enabled)
        self.assertEqual(
            [call.args[0][-1] for call in self.network.hosts["h1"].exec.call_args_list],
            ["up", "down"],
        )
        self.network.hosts["h3"].exec.assert_not_called()

    def test_link_activation_interrupt_rolls_back_every_attempted_host(self):
        self.runtime.network = self.network
        hosts = self.network.hosts
        hosts["h2"].exec.side_effect = [None, RuntimeError("cannot disable h2")]
        hosts["h3"].exec.side_effect = [KeyboardInterrupt, None]

        with (
            mock.patch.object(self.runtime, "ensure_running"),
            self.assertRaises(KeyboardInterrupt) as raised,
        ):
            self.runtime.enable_links()

        for name in ("h1", "h2", "h3"):
            self.assertEqual(
                [call.args[0][-1] for call in hosts[name].exec.call_args_list],
                ["up", "down"],
            )
        hosts["h4"].exec.assert_not_called()
        self.assertIn("cannot disable h2", "".join(raised.exception.__notes__))
        self.assertFalse(self.runtime.links_enabled)
        self.assertEqual(self.runtime.pending_link_rollbacks, ("h2",))

    def test_link_retry_finishes_pending_rollbacks_before_enabling_hosts(self):
        self.runtime.network = self.network
        hosts = self.network.hosts
        activation = RuntimeError("cannot enable h3")
        retry = RuntimeError("h2 still busy")
        hosts["h2"].exec.side_effect = [
            None, RuntimeError("h2 busy"), retry, None, None
        ]
        hosts["h3"].exec.side_effect = [activation, RuntimeError("h3 busy"), None, None]

        with mock.patch.object(self.runtime, "ensure_running"):
            with self.assertRaises(RuntimeError) as raised:
                self.runtime.enable_links()
            self.assertIs(raised.exception, activation)
            self.assertEqual(self.runtime.pending_link_rollbacks, ("h3", "h2"))

            with self.assertRaisesRegex(RuntimeError, "h2 still busy") as raised:
                self.runtime.enable_links()
            self.assertIs(raised.exception.__cause__, retry)
            self.assertEqual(self.runtime.pending_link_rollbacks, ("h2",))
            self.assertFalse(self.runtime.links_enabled)
            self.assertEqual(hosts["h1"].exec.call_count, 2)
            hosts["h4"].exec.assert_not_called()

            self.runtime.enable_links()

        self.assertTrue(self.runtime.links_enabled)
        self.assertFalse(self.runtime.pending_link_rollbacks)
        self.assertEqual(
            [call.args[0][-1] for call in hosts["h2"].exec.call_args_list],
            ["up", "down", "down", "down", "up"],
        )
        self.assertEqual(
            [call.args[0][-1] for call in hosts["h3"].exec.call_args_list],
            ["up", "down", "down", "up"],
        )

    def test_link_rollback_state_survives_failed_network_stop(self):
        self.runtime.network = self.network
        self.network.hosts["h1"].exec.side_effect = RuntimeError("h1 unavailable")
        self.network.stop.side_effect = [RuntimeError("network busy"), None]
        with mock.patch.object(self.runtime, "ensure_running"):
            with self.assertRaisesRegex(RuntimeError, "h1 unavailable"):
                self.runtime.enable_links()
            with self.assertRaisesRegex(RuntimeError, "network busy"):
                self.runtime.stop()
            self.assertEqual(self.runtime.pending_link_rollbacks, ("h1",))
            with self.assertRaisesRegex(RuntimeError, "closed"):
                self.runtime.enable_links()

        self.runtime.stop()
        self.assertFalse(self.runtime.pending_link_rollbacks)
        self.assertTrue(self.runtime.cleanup_complete)

    def test_failed_health_check_after_activation_disables_links(self):
        self.runtime.network = self.network
        error = RuntimeError("controller exited")
        with (
            mock.patch.object(
                self.runtime, "ensure_running", side_effect=[None, error]
            ),
            self.assertRaises(RuntimeError) as raised,
        ):
            self.runtime.enable_links()

        self.assertIs(raised.exception, error)
        self.assertFalse(self.runtime.links_enabled)
        for host in self.network.hosts.values():
            self.assertEqual(
                [call.args[0][-1] for call in host.exec.call_args_list], ["up", "down"]
            )

    def test_failed_verification_never_enables_hosts(self):
        def start_controller():
            for name, host in self.network.hosts.items():
                host.exec.assert_any_call(
                    ["ip", "link", "set", f"{name}-eth0", "down"], capture_output=True
                )

        result = subprocess.CompletedProcess([], 1, stderr="unexpected learned MAC")
        with (
            mock.patch.object(
                self.runtime, "_start_controller", side_effect=start_controller
            ),
            mock.patch.object(self.runtime, "_wait_controller_ready"),
            mock.patch.object(self.runtime, "query", return_value=result) as query,
        ):
            with self.assertRaisesRegex(RuntimeError, "unexpected learned MAC"):
                self.runtime.start()
        query.assert_called_once_with("--verify-only")
        for host in self.network.hosts.values():
            for call in host.exec.call_args_list:
                self.assertNotEqual(call.args[0][-1], "up")
        self.network.stop.assert_called_once_with()
        self.assertTrue(self.runtime.cleanup_complete)

    def test_shutdown_stops_controller_before_network(self):
        events = mock.Mock()
        self.runtime.network = self.network
        self.runtime.controller = mock.Mock(returncode=0)
        self.runtime.controller.poll.return_value = None
        events.attach_mock(self.runtime.controller.wait, "wait")
        events.attach_mock(self.network.stop, "stop")

        self.runtime.stop()

        self.assertEqual(
            events.mock_calls, [mock.call.wait(timeout=10), mock.call.stop()]
        )

    def test_unreadable_log_preserves_controller_exit_status(self):
        (self.runtime.runtime_dir / "controller.log").mkdir()
        self.runtime.controller = mock.Mock(returncode=17)
        self.runtime.controller.poll.return_value = 17
        self.runtime.controller_was_ready = True

        with self.assertRaisesRegex(
            RuntimeError, "controller exited unexpectedly with status 17"
        ) as raised:
            self.runtime.stop()

        self.assertIn("cannot read controller.log", str(raised.exception))
        self.assertFalse(self.runtime.runtime_dir.exists())

    def test_controller_exit_during_startup_is_reported_once(self):
        (self.runtime.runtime_dir / "controller.log").write_text("controller ready\n")
        self.runtime.controller = mock.Mock(returncode=0)
        self.runtime.controller.poll.side_effect = (
            lambda: 0 if self.runtime.controller_was_ready else None
        )

        with mock.patch.object(self.runtime, "_start_controller"):
            with self.assertRaisesRegex(
                RuntimeError, "runtime startup failed"
            ) as raised:
                self.runtime.start()

        message = str(raised.exception)
        self.assertIn("controller exited unexpectedly with status 0", message)
        self.assertEqual(message.count("status 0"), 1)
        self.assertEqual(message.count("controller ready"), 1)
        self.assertNotIn("cleanup failed", message)
        self.assertTrue(self.runtime.cleanup_complete)
        self.network.stop.assert_called_once_with()

    def test_controller_exit_and_cleanup_failure_allow_cleanup_retry(self):
        self.runtime.controller = mock.Mock(returncode=17)
        self.runtime.controller.poll.return_value = 17
        self.runtime.controller_was_ready = True
        self.runtime.network = self.network
        self.network.stop.side_effect = [RuntimeError("busy namespace"), None]

        with self.assertRaisesRegex(
            RuntimeError, "controller exited unexpectedly"
        ) as raised:
            self.runtime.stop()

        self.assertIn(
            "cleanup failed: stop P4Net: busy namespace", str(raised.exception)
        )
        self.assertFalse(self.runtime.cleanup_complete)
        self.runtime.stop()
        self.assertTrue(self.runtime.cleanup_complete)
        self.assertEqual(self.network.stop.call_count, 2)

    def test_controller_exit_after_stop_timeout_allows_cleanup_retry(self):
        process = mock.Mock(returncode=-signal.SIGKILL)
        process.poll.side_effect = [None, -signal.SIGKILL]
        process.wait.side_effect = [
            subprocess.TimeoutExpired("controller", 10),
            subprocess.TimeoutExpired("controller", 2),
            -signal.SIGKILL,
        ]
        self.runtime.controller = process
        self.runtime.controller_was_ready = True

        with self.assertRaisesRegex(RuntimeError, "cleanup failed: stop controller"):
            self.runtime.stop()

        self.assertFalse(self.runtime.cleanup_complete)
        self.runtime.stop()
        self.assertTrue(self.runtime.cleanup_complete)
        process.terminate.assert_called_once_with()
        process.kill.assert_called_once_with()

    def test_switch_exit_prevents_controller_start(self):
        self.bmv2.returncode.return_value = 17
        (self.runtime.runtime_dir / "s1.log").write_text("switch failure\n")
        with mock.patch.object(self.runtime, "_start_controller") as start:
            with self.assertRaisesRegex(
                RuntimeError, "BMv2 exited unexpectedly with status 17"
            ) as raised:
                self.runtime.start()

        start.assert_not_called()
        self.assertEqual(str(raised.exception).count("switch failure"), 1)
        self.network.stop.assert_called_once_with()
        self.assertTrue(self.runtime.cleanup_complete)

    def test_switch_exit_interrupts_controller_readiness_wait(self):
        self.runtime.bmv2 = self.bmv2
        self.bmv2.returncode.return_value = -9
        with self.assertRaisesRegex(RuntimeError, "BMv2 exited unexpectedly"):
            self.runtime._wait_controller_ready()
        self.assertFalse(self.runtime.controller_was_ready)

    def test_stop_reports_an_unexpected_clean_switch_exit_only_once(self):
        self.runtime.network = self.network
        self.runtime.bmv2 = self.bmv2
        self.bmv2.returncode.return_value = 0
        (self.runtime.runtime_dir / "s1.log").write_text("last switch message\n")
        with self.assertRaisesRegex(
            RuntimeError, "BMv2 exited unexpectedly with status 0"
        ) as raised:
            self.runtime.stop()

        self.assertIn("last switch message", str(raised.exception))
        self.assertTrue(self.runtime.cleanup_complete)
        self.assertFalse(self.runtime.runtime_dir.exists())
        self.runtime.stop()
        self.network.stop.assert_called_once_with()

    def test_stop_reports_switch_exit_that_finishes_during_shutdown(self):
        self.runtime.network = self.network
        self.runtime.bmv2 = self.bmv2

        def finish_exit():
            self.bmv2.returncode.return_value = -signal.SIGKILL

        self.network.stop.side_effect = finish_exit
        with self.assertRaisesRegex(
            RuntimeError, "BMv2 exited unexpectedly with status -9"
        ):
            self.runtime.stop()

        self.assertTrue(self.runtime.cleanup_complete)
        self.assertFalse(self.runtime.runtime_dir.exists())

    def test_interrupted_controller_start_keeps_links_down(self):
        def start_controller():
            signal.raise_signal(signal.SIGTERM)

        with (
            mock.patch.object(run, "LearningSwitchRuntime", return_value=self.runtime),
            mock.patch.object(run, "P4NetShell") as shell,
            mock.patch.object(
                self.runtime, "_start_controller", side_effect=start_controller
            ),
            mock.patch.object(self.runtime, "_wait_controller_ready"),
            mock.patch.object(self.runtime, "ensure_running"),
            mock.patch.object(self.runtime, "query", return_value=mock.Mock(returncode=0)),
            mock.patch.object(self.runtime, "enable_links") as enable,
        ):
            run.main()
        enable.assert_not_called()
        shell.assert_not_called()
        self.network.stop.assert_called_once_with()

    def test_cli_preserves_startup_error_when_cleanup_retry_fails(self):
        error = RuntimeError("switch readiness failed")
        self.network.start.side_effect = error
        self.network.is_running = False
        self.network.stop.side_effect = [
            RuntimeError("namespace busy"),
            RuntimeError("retry denied"),
            None,
        ]
        (self.runtime.runtime_dir / "s1.log").write_text("listener failed\n")
        handlers = [signal.getsignal(sig) for sig in run.EXIT_SIGNALS]

        with (
            mock.patch.object(run, "LearningSwitchRuntime", return_value=self.runtime),
            self.assertRaises(RuntimeError) as raised,
        ):
            run.main()

        failure = raised.exception
        self.assertIs(failure.__cause__, error)
        self.assertIn("switch readiness failed", str(failure))
        self.assertIn("namespace busy", str(failure))
        self.assertIn("listener failed", str(failure))
        output = "".join(traceback.format_exception_only(failure))
        self.assertIn("retry denied", output)
        self.assertEqual(output.count("listener failed"), 1)
        self.assertEqual([signal.getsignal(sig) for sig in run.EXIT_SIGNALS], handlers)
        self.assertEqual(self.network.stop.call_count, 2)
        self.assertFalse(self.runtime.cleanup_complete)
        self.runtime.stop()
        self.assertTrue(self.runtime.cleanup_complete)

    def test_cli_propagates_shutdown_error_after_normal_shell_exit(self):
        error = RuntimeError("shutdown failed")
        with (
            mock.patch.object(run, "LearningSwitchRuntime") as factory,
            mock.patch.object(run, "P4NetShell"),
            self.assertRaises(RuntimeError) as raised,
        ):
            factory.return_value.stop.side_effect = error
            run.main()

        self.assertIs(raised.exception, error)

    def test_network_cleanup_can_be_retried(self):
        self.runtime.network = self.network
        self.network.stop.side_effect = [RuntimeError("busy namespace"), None]
        with self.assertRaisesRegex(RuntimeError, "busy namespace"):
            self.runtime.stop()
        self.assertFalse(self.runtime.cleanup_complete)
        self.runtime.stop()
        self.assertTrue(self.runtime.cleanup_complete)

    def test_failed_resource_checks_preserve_other_cleanup_results(self):
        self.runtime.network = self.network
        self.runtime.bmv2 = self.bmv2
        self.runtime.process_markers = {"controller": (1, "a"), "BMv2": (2, "b")}
        self.network.stop.side_effect = [RuntimeError("network busy"), None]
        with (
            mock.patch.object(
                RUNTIME,
                "process_is_alive",
                side_effect=[PermissionError("denied"), True],
            ),
            mock.patch.object(
                RUNTIME, "tcp_port_open", side_effect=[OSError("no sockets"), False]
            ) as ports,
            mock.patch.object(
                RUNTIME, "existing_interfaces", side_effect=OSError("busy")
            ),
            mock.patch.object(RUNTIME, "existing_namespaces", return_value=["h4"]),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "runtime cleanup failed"
            ) as raised:
                self.runtime.stop()

        message = str(raised.exception)
        self.assertIn("stop P4Net: network busy", message)
        self.assertIn("check controller process: denied", message)
        self.assertIn("owned processes remain: ['BMv2']", message)
        self.assertIn("check control port 50052: no sockets", message)
        ports.assert_any_call(9091)
        self.assertIn("check switch interfaces: busy", message)
        self.assertIn("host namespaces remain: ['h4']", message)
        self.assertFalse(self.runtime.cleanup_complete)
        self.assertFalse(self.runtime.runtime_dir.exists())
        self.runtime.stop()
        self.assertTrue(self.runtime.cleanup_complete)

    def test_cleanup_rechecks_both_control_ports_while_waiting(self):
        self.runtime.bmv2 = self.bmv2
        probes = {
            50052: mock.Mock(side_effect=[False, OSError("unavailable")]),
            9091: mock.Mock(side_effect=[True, False]),
        }
        with mock.patch.object(
            RUNTIME, "tcp_port_open", side_effect=lambda port: probes[port]()
        ):
            with self.assertRaisesRegex(
                RuntimeError, "control port 50052: unavailable"
            ):
                self.runtime.stop()
        self.assertEqual(probes[9091].call_count, 2)


class RuntimeLifecycleTest(unittest.TestCase):
    def test_cleanup_verification_error_does_not_skip_directory_removal(self):
        runtime = RUNTIME.LearningSwitchRuntime(ROOT)
        self.addCleanup(runtime.stop)
        with mock.patch.object(
            runtime, "_check_cleanup", side_effect=OSError("verification aborted")
        ):
            with self.assertRaisesRegex(RuntimeError, "verification aborted"):
                runtime.stop()

        self.assertFalse(runtime.cleanup_complete)
        self.assertFalse(runtime.runtime_dir.exists())
        runtime.stop()
        self.assertTrue(runtime.cleanup_complete)

    def test_invalid_namespace_directory_fails_cleanup_verification(self):
        runtime = RUNTIME.LearningSwitchRuntime(ROOT)
        netns = runtime.runtime_dir / "netns"
        netns.touch()
        self.enterContext(mock.patch.object(RUNTIME, "NETNS_DIR", netns))
        self.enterContext(
            mock.patch.object(RUNTIME, "existing_interfaces", return_value=[])
        )
        self.enterContext(
            mock.patch.object(RUNTIME, "tcp_port_open", return_value=False)
        )
        self.addCleanup(runtime.stop)
        runtime.network = mock.Mock(is_running=False)

        with self.assertRaisesRegex(RuntimeError, "check host namespaces"):
            runtime.stop()

        self.assertFalse(runtime.cleanup_complete)
        self.assertFalse(runtime.runtime_dir.exists())
        runtime.stop()
        self.assertTrue(runtime.cleanup_complete)

    def test_runtime_directory_cleanup_can_be_retried(self):
        runtime = RUNTIME.LearningSwitchRuntime(ROOT)
        self.addCleanup(runtime._temporary.cleanup)
        with mock.patch.object(
            runtime._temporary, "cleanup", side_effect=PermissionError("busy")
        ):
            with self.assertRaisesRegex(RuntimeError, "remove runtime directory: busy"):
                runtime.stop()

        self.assertFalse(runtime.cleanup_complete)
        self.assertTrue(runtime.runtime_dir.is_dir())
        with mock.patch.object(runtime, "_preflight", side_effect=AssertionError):
            with self.assertRaisesRegex(RuntimeError, "closed"):
                runtime.start()

        runtime.stop()
        self.assertTrue(runtime.cleanup_complete)
        self.assertFalse(runtime.runtime_dir.exists())

    def test_cleanup_detects_a_directory_left_after_a_silent_retry(self):
        runtime = RUNTIME.LearningSwitchRuntime(ROOT)
        self.addCleanup(runtime._temporary.cleanup)
        with mock.patch.object(
            runtime._temporary, "cleanup", side_effect=[PermissionError("busy"), None]
        ):
            with self.assertRaisesRegex(RuntimeError, "remove runtime directory: busy"):
                runtime.stop()
            with self.assertRaisesRegex(RuntimeError, "still exists"):
                runtime.stop()

        self.assertFalse(runtime.cleanup_complete)
        self.assertTrue(runtime.runtime_dir.is_dir())
        runtime.stop()
        self.assertTrue(runtime.cleanup_complete)
        self.assertFalse(runtime.runtime_dir.exists())

    def test_runtime_is_single_use_after_cleanup(self):
        runtime = RUNTIME.LearningSwitchRuntime(ROOT)
        runtime_dir = runtime.runtime_dir

        runtime.stop()

        self.assertTrue(runtime.cleanup_complete)
        self.assertFalse(runtime_dir.exists())
        with self.assertRaisesRegex(RuntimeError, "closed"):
            runtime.start()
        runtime.stop()

    def test_startup_interrupt_cleans_a_partially_built_network(self):
        network = mock.Mock()
        network.start.side_effect = KeyboardInterrupt
        runtime = RUNTIME.LearningSwitchRuntime(ROOT)
        runtime_dir = runtime.runtime_dir

        with mock.patch.object(runtime, "_preflight"), mock.patch.object(
            runtime,
            "_check_cleanup",
            return_value=[],
        ), mock.patch.object(RUNTIME, "create_network", return_value=network):
            with self.assertRaises(KeyboardInterrupt):
                runtime.start()

        network.stop.assert_called_once_with()
        self.assertTrue(runtime.cleanup_complete)
        self.assertFalse(runtime_dir.exists())

    def test_stop_reports_a_controller_that_exited_after_readiness(self):
        runtime = RUNTIME.LearningSwitchRuntime(ROOT)
        runtime_dir = runtime.runtime_dir
        (runtime_dir / "controller.log").write_text(
            "controller ready\ndigest stream failed\n",
            encoding="utf-8",
        )
        process = mock.Mock(returncode=17)
        process.poll.return_value = 17
        runtime.controller = process
        runtime.controller_was_ready = True

        with self.assertRaisesRegex(
            RuntimeError,
            "controller exited unexpectedly with status 17",
        ) as raised:
            runtime.stop()

        self.assertIn("digest stream failed", str(raised.exception))
        self.assertFalse(runtime_dir.exists())
        self.assertTrue(runtime.cleanup_complete)
        runtime.stop()
        process.wait.assert_called_once_with()

    def test_nonzero_controller_status_after_termination_is_reported(self):
        runtime = RUNTIME.LearningSwitchRuntime(ROOT)
        runtime.controller = mock.Mock(returncode=-signal.SIGKILL)
        runtime.controller.poll.return_value = None

        with self.assertRaisesRegex(RuntimeError, "controller stopped with status -9"):
            runtime.stop()

        runtime.controller.wait.assert_called_once_with(timeout=10)
        self.assertTrue(runtime.cleanup_complete)
        self.assertFalse(runtime.runtime_dir.exists())

    def test_controller_readiness_is_recorded(self):
        runtime = RUNTIME.LearningSwitchRuntime(ROOT)
        runtime.bmv2 = mock.Mock()
        runtime.bmv2.returncode.return_value = None
        process = mock.Mock()
        process.poll.return_value = None
        runtime.controller = process
        try:
            with mock.patch.object(
                runtime,
                "_log_tail",
                return_value="controller ready",
            ):
                runtime._wait_controller_ready()

            self.assertTrue(runtime.controller_was_ready)
        finally:
            runtime.controller = None
            runtime.stop()

    def test_stop_accepts_an_exit_before_readiness(self):
        runtime = RUNTIME.LearningSwitchRuntime(ROOT)
        runtime_dir = runtime.runtime_dir
        process = mock.Mock(returncode=1)
        process.poll.return_value = 1
        runtime.controller = process

        runtime.stop()

        process.wait.assert_called_once_with()
        self.assertTrue(runtime.cleanup_complete)
        self.assertFalse(runtime_dir.exists())


if __name__ == "__main__":
    unittest.main()
