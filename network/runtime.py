import multiprocessing
import os
import signal
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from pyroute2 import config as netlink_config

from .topology import (
    DEVICE_ID,
    GRPC_PORT,
    P4RUNTIME_ADDRESS,
    SWITCH_INTERFACES,
    SWITCH_PORTS,
    THRIFT_PORT,
    create_network,
    host_interface,
)


NETNS_DIR = Path("/var/run/netns")
CONTROL_PORTS = (GRPC_PORT, THRIFT_PORT)


def configure_namespace_processes():
    # pyroute2 normally forks the caller. Use a single-threaded fork server
    # for namespace helpers while P4Net starts in a worker thread.
    multiprocessing.set_start_method("forkserver")
    multiprocessing.set_forkserver_preload(["pyroute2", "p4net", "p4net.cli"])
    netlink_config.child_process_mode = "mp"


def tcp_port_open(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(0.05)
        try:
            connection.connect(("127.0.0.1", port))
        except ConnectionRefusedError:
            return False
        return True


def existing_interfaces():
    names = {name for _, name in socket.if_nameindex()}
    return [name for name in SWITCH_INTERFACES if name in names]


def existing_namespaces():
    namespaces = []
    for name in SWITCH_PORTS:
        try:
            (NETNS_DIR / name).stat()
        except FileNotFoundError:
            continue
        namespaces.append(name)
    return namespaces


def process_marker(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except (FileNotFoundError, ProcessLookupError):
        return None
    fields = stat.rsplit(")", 1)[1].split()
    return pid, fields[19]


def process_is_alive(marker):
    if marker is None:
        return False
    return process_marker(marker[0]) == marker


def wait_until(predicate, timeout, interval=0.05):
    deadline = time.monotonic() + timeout
    while True:
        if predicate():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(interval, remaining))


def _run_host_command(host, argv):
    try:
        host.exec(argv, capture_output=True)
    except subprocess.CalledProcessError as error:
        message = f"{host.name}: {' '.join(argv)} exited with status {error.returncode}"
        output = (error.stderr or b"").strip() or (error.stdout or b"").strip()
        if output:
            message += "\n" + output.decode(errors="replace")
        raise RuntimeError(message) from error


def _set_host_link(host, status):
    _run_host_command(host, ["ip", "link", "set", host_interface(host), status])


class LearningSwitchRuntime:
    def __init__(
        self,
        project_root,
        controller_binary=None,
        p4info=None,
        device_config=None,
        startup_timeout=10.0,
    ):
        self.project_root = Path(project_root).resolve()
        self.controller_binary = Path(
            controller_binary
            or self.project_root / "build" / "learning-controller"
        )
        self.p4info = Path(
            p4info
            or self.project_root / "build" / "learning_switch.p4info.txtpb"
        )
        self.device_config = Path(
            device_config
            or self.project_root / "build" / "learning_switch.json"
        )
        self.startup_timeout = startup_timeout
        self._temporary = tempfile.TemporaryDirectory(prefix="p4-l2-learning-")
        self.runtime_dir = Path(self._temporary.name)
        self.network = None
        self.controller = None
        self.controller_was_ready = False
        self._controller_exit_reported = False
        self.bmv2 = None
        self._switch_exit_reported = False
        self.process_markers = {}
        self.links_enabled = False
        # A failed down command leaves the host's link state unconfirmed.
        self.pending_link_rollbacks = ()
        self._shutdown_started = False
        self.cleanup_complete = False
        self.last_log_tail = ""

    def __enter__(self):
        return self.start()

    def __exit__(self, _exc_type, _exc_value, _traceback):
        try:
            self.stop()
        except Exception as stop_error:
            if _exc_value is not None:
                raise RuntimeError(f"{_exc_value}; {stop_error}") from _exc_value
            raise

    def _preflight(self):
        if os.geteuid() != 0:
            raise PermissionError("P4Net runtime requires root privileges")
        if not self.controller_binary.is_file():
            raise FileNotFoundError(
                f"controller binary not found: {self.controller_binary}"
            )
        interfaces = existing_interfaces()
        if interfaces:
            raise RuntimeError(f"switch interfaces already exist: {interfaces}")
        namespaces = existing_namespaces()
        if namespaces:
            raise RuntimeError(f"host namespaces already exist: {namespaces}")
        occupied = []
        for port in CONTROL_PORTS:
            try:
                is_open = tcp_port_open(port)
            except OSError as error:
                raise RuntimeError(
                    f"cannot check control port {port}: {error}"
                ) from error
            if is_open:
                occupied.append(port)
        if occupied:
            raise RuntimeError(f"control ports already in use: {occupied}")

    def _configure_hosts(self):
        for host in self.network.hosts.values():
            interface = host_interface(host)
            _run_host_command(
                host,
                ["ethtool", "-K", interface, "rx", "off", "tx", "off", "sg", "off"],
            )
            _run_host_command(
                host,
                [
                    "sysctl",
                    "-q",
                    "-w",
                    "net.ipv6.conf.all.disable_ipv6=1",
                    "net.ipv6.conf.default.disable_ipv6=1",
                    "net.ipv6.conf.lo.disable_ipv6=1",
                ],
            )

    def _controller_command(self, *extra):
        return [
            str(self.controller_binary),
            "--address",
            P4RUNTIME_ADDRESS,
            "--device-id",
            str(DEVICE_ID),
            "--p4info",
            str(self.p4info),
            "--device-config",
            str(self.device_config),
            *extra,
        ]

    def _start_controller(self):
        log_path = self.runtime_dir / "controller.log"
        with log_path.open("w", encoding="utf-8") as log:
            self.controller = subprocess.Popen(
                self._controller_command(),
                cwd=self.project_root,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        self.process_markers["controller"] = process_marker(self.controller.pid)

    def _log_tail(self, filename="controller.log", lines=20):
        path = self.runtime_dir / filename
        try:
            content = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except FileNotFoundError:
            return ""
        return "\n".join(content[-lines:])

    def _diagnostic_log(self, *filenames):
        errors = []
        for filename in filenames:
            try:
                tail = self._log_tail(filename)
            except OSError as error:
                errors.append(f"cannot read {filename}: {error}")
                continue
            if tail:
                return tail
        return "\n".join(errors)

    def _wait_controller_ready(self):
        def ready():
            self._ensure_switch_alive()
            if self.controller.poll() is not None:
                return True
            return "controller ready" in self._log_tail()

        if not wait_until(ready, self.startup_timeout):
            raise RuntimeError("controller readiness timeout")
        if self.controller.poll() is not None:
            raise RuntimeError(
                f"controller exited with status {self.controller.returncode}"
            )
        if "controller ready" not in self._log_tail():
            raise RuntimeError("controller exited before readiness")
        self.controller_was_ready = True

    def query(self, *arguments, timeout=5.0):
        self.ensure_running()
        return subprocess.run(
            self._controller_command(*arguments),
            cwd=self.project_root,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def _switch_failure(self, expected_statuses=()):
        if self.bmv2 is None:
            return None
        status = self.bmv2.returncode()
        if status is None or status in expected_statuses:
            return None
        message = f"BMv2 exited unexpectedly with status {status}"
        detail = self._diagnostic_log("s1.log")
        return f"{message}\n{detail}" if detail else message

    def _ensure_switch_alive(self):
        if self.bmv2 is None:
            raise RuntimeError("BMv2 has not started")
        message = self._switch_failure()
        if message:
            self._switch_exit_reported = True
            raise RuntimeError(message)

    def _controller_exit_message(self):
        status = self.controller.returncode
        message = f"controller exited unexpectedly with status {status}"
        detail = self._diagnostic_log("controller.log")
        return f"{message}; log tail:\n{detail}" if detail else message

    def ensure_running(self):
        self._ensure_switch_alive()
        if self.controller is None:
            raise RuntimeError("controller has not started")
        if self.controller.poll() is not None:
            self._controller_exit_reported = True
            raise RuntimeError(self._controller_exit_message())

    def _rollback_links(self):
        failures = {}
        for name in self.pending_link_rollbacks:
            try:
                _set_host_link(self.network.hosts[name], "down")
            except Exception as error:
                failures[name] = error
        self.pending_link_rollbacks = tuple(failures)
        return list(failures.values())

    def enable_links(self):
        if self._shutdown_started:
            raise RuntimeError("runtime is closed")
        if self.pending_link_rollbacks:
            failures = self._rollback_links()
            if failures:
                detail = "; ".join(str(error) for error in failures)
                raise RuntimeError(f"link rollback failed: {detail}") from failures[0]

        self.ensure_running()
        if self.links_enabled:
            return

        attempted = []
        try:
            for name, host in self.network.hosts.items():
                # An interrupted command may already have brought the link up.
                attempted.append(name)
                _set_host_link(host, "up")
            self.ensure_running()
        except BaseException as error:
            self.pending_link_rollbacks = tuple(reversed(attempted))
            for rollback_error in self._rollback_links():
                error.add_note(f"During link rollback: {rollback_error}")
            raise
        self.links_enabled = True

    def _start_network(self):
        def start_and_track_switch():
            self.network.start()
            self.bmv2 = self.network.switch("s1").bmv2
            self.process_markers["BMv2"] = process_marker(self.bmv2.pid)

        # Keep P4Net's automatic signal handlers off the main thread.
        # Record the switch even if the caller is interrupted while waiting.
        with ThreadPoolExecutor(max_workers=1) as startup:
            startup.submit(start_and_track_switch).result()

        # P4Net brings up both ends of each link. Gate the hosts while BMv2
        # still has no pipeline, before the controller installs it.
        for host in self.network.hosts.values():
            _set_host_link(host, "down")
        self._configure_hosts()

    def _rollback_startup(self):
        try:
            if not (self._switch_exit_reported or self._controller_exit_reported):
                self.last_log_tail = self._diagnostic_log("controller.log", "s1.log")
        finally:
            self.stop()

    def start(self, enable_links=True):
        if self._shutdown_started:
            raise RuntimeError("runtime is closed")
        if self.network is not None:
            raise RuntimeError("runtime is already started")
        try:
            self._preflight()
            self.network = create_network(self.runtime_dir)
            self._start_network()
            self._ensure_switch_alive()
            self._start_controller()
            self._wait_controller_ready()
            verification = self.query("--verify-only")
            if verification.returncode != 0:
                detail = (verification.stderr or verification.stdout).strip()
                raise RuntimeError(f"startup state verification failed: {detail}")
            if enable_links:
                self.enable_links()
            else:
                self.ensure_running()
            return self
        except BaseException as error:
            try:
                self._rollback_startup()
            except Exception as stop_error:
                stop_detail = f"; {stop_error}"
            else:
                if not isinstance(error, Exception):
                    raise
                stop_detail = ""

            message = f"runtime startup failed: {error}{stop_detail}"
            # An unexpected exit detected by stop() can already include the log.
            if self.last_log_tail and f"\n{self.last_log_tail}" not in message:
                message += f"\n{self.last_log_tail}"
            raise RuntimeError(message) from error

    def _stop_controller(self):
        if self.controller is None:
            return
        was_running = self.controller.poll() is None
        unexpected_exit = self.controller_was_ready and not was_running
        # A requested exit may finish after wait() times out, before a retry.
        self.controller_was_ready = False
        if was_running:
            try:
                self.controller.terminate()
            except ProcessLookupError:
                pass
            try:
                self.controller.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    self.controller.kill()
                except ProcessLookupError:
                    pass
                self.controller.wait(timeout=2)
        else:
            self.controller.wait()
        if unexpected_exit and not self._controller_exit_reported:
            return self._controller_exit_message()
        if was_running and self.controller.returncode != 0:
            return f"controller stopped with status {self.controller.returncode}"

    def _check_cleanup(self):
        errors = []

        def check(resource, probe, *args):
            try:
                return probe(*args)
            except Exception as error:
                errors.append(f"check {resource}: {error}")
                return None

        alive = [
            name
            for name, marker in self.process_markers.items()
            if check(f"{name} process", process_is_alive, marker)
        ]
        if alive:
            errors.append(f"owned processes remain: {alive}")
        # P4Net can launch BMv2 and roll back before exposing the switch.
        if self.network is not None or self.bmv2 is not None:
            port_states = {}

            def ports_closed():
                for port in CONTROL_PORTS:
                    # A failed probe is already recorded for this stop attempt.
                    if port in port_states and port_states[port] is None:
                        continue
                    port_states[port] = check(
                        f"control port {port}", tcp_port_open, port
                    )
                return not any(port_states.values())

            if not wait_until(ports_closed, 2.0):
                occupied = [port for port, is_open in port_states.items() if is_open]
                errors.append(f"control ports remain open: {occupied}")
        if self.network is not None:
            interfaces = check("switch interfaces", existing_interfaces)
            if interfaces:
                errors.append(f"switch interfaces remain: {interfaces}")
            namespaces = check("host namespaces", existing_namespaces)
            if namespaces:
                errors.append(f"host namespaces remain: {namespaces}")
        return errors

    def _remove_runtime_dir(self):
        if self._temporary is None:
            return
        self._temporary.cleanup()
        # On retry, TemporaryDirectory can silently skip an inaccessible path.
        try:
            self.runtime_dir.lstat()
        except FileNotFoundError:
            self._temporary = None
        else:
            raise OSError(f"{self.runtime_dir} still exists")

    def stop(self):
        if self.cleanup_complete:
            return
        self._shutdown_started = True
        failures = []
        cleanup_errors = []
        try:
            controller_failure = self._stop_controller()
            if controller_failure:
                failures.append(controller_failure)
        except Exception as error:
            cleanup_errors.append(f"stop controller: {error}")

        switch_failure = None
        if self.network is not None:
            # Any exit before P4Net sends SIGTERM is unexpected, even status 0.
            check_switch = self.network.is_running and not self._switch_exit_reported
            if check_switch:
                switch_failure = self._switch_failure()
            try:
                self.network.stop()
                self.links_enabled = False
                self.pending_link_rollbacks = ()
            except Exception as error:
                cleanup_errors.append(f"stop P4Net: {error}")
            # A dying switch may become waitable only during network.stop().
            if check_switch and switch_failure is None:
                switch_failure = self._switch_failure(
                    expected_statuses=(0, -signal.SIGTERM)
                )
            if switch_failure:
                self._switch_exit_reported = True
                failures.append(switch_failure)

        try:
            cleanup_errors.extend(self._check_cleanup())
        except Exception as error:
            cleanup_errors.append(f"check remaining resources: {error}")

        try:
            self._remove_runtime_dir()
        except OSError as error:
            cleanup_errors.append(f"remove runtime directory: {error}")

        self.cleanup_complete = not cleanup_errors
        if cleanup_errors:
            failures.append("runtime cleanup failed: " + "; ".join(cleanup_errors))
        if failures:
            raise RuntimeError("; ".join(failures))

    @property
    def hosts(self):
        if self.network is None:
            return {}
        return self.network.hosts
