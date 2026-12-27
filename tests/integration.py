import collections
import errno
import json
import os
import secrets
import selectors
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from network.runtime import (  # noqa: E402
    CONTROL_PORTS,
    NETNS_DIR,
    LearningSwitchRuntime,
    configure_namespace_processes,
    process_is_alive,
    tcp_port_open,
    wait_until,
)
from network.topology import (  # noqa: E402
    SWITCH_INTERFACES,
    SWITCH_PORTS,
    host_interface,
)


MAC1 = "00:00:00:00:00:01"
MAC2 = "00:00:00:00:00:02"
MAC3 = "00:00:00:00:00:03"
MAC4 = "00:00:00:00:00:04"
MULTICAST_DESTINATION = "01:00:5e:00:00:01"
INVALID_MULTICAST_SOURCE = "01:00:5e:00:00:09"
ZERO_SOURCE = "00:00:00:00:00:00"
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1


@dataclass(frozen=True)
class EthernetFrame:
    data: bytes
    token: bytes
    source: str
    destination: str
    ether_type: int


def unique_token(label):
    return b"p4-l2:" + label.encode("ascii") + b":" + secrets.token_bytes(12)


def custom_frame(label, source, destination, ether_type=0x88B5):
    token = unique_token(label)
    packet = Ether(src=source, dst=destination, type=ether_type) / Raw(
        token + secrets.token_bytes(64)
    )
    return EthernetFrame(bytes(packet), token, source, destination, ether_type)


def ipv4_frame(label, source, destination):
    token = unique_token(label)
    packet = (
        Ether(src=source, dst=destination, type=0x0800)
        / IP(
            src="192.0.2.2",
            dst="198.51.100.1",
            tos=0xB8,
            ttl=37,
            id=0x4217,
        )
        / UDP(sport=41000, dport=42000)
        / Raw(token + secrets.token_bytes(48))
    )
    return EthernetFrame(bytes(packet), token, source, destination, 0x0800)


def arp_frame(label, source, destination):
    token = unique_token(label)
    packet = (
        Ether(src=source, dst=destination, type=0x0806)
        / ARP(
            op=1,
            hwsrc=source,
            psrc="10.0.0.3",
            hwdst="00:00:00:00:00:00",
            pdst="10.0.0.99",
        )
        / Raw(token + secrets.token_bytes(32))
    )
    return EthernetFrame(bytes(packet), token, source, destination, 0x0806)


@contextmanager
def host_namespace(host):
    path = NETNS_DIR / host.namespace.name
    with open("/proc/thread-self/ns/net", "rb") as original, path.open("rb") as target:
        try:
            os.setns(target.fileno(), os.CLONE_NEWNET)
            yield host_interface(host)
        finally:
            os.setns(original.fileno(), os.CLONE_NEWNET)


class PortCapture:
    def __init__(self, runtime):
        self.runtime = runtime
        self.selector = selectors.DefaultSelector()
        self.sockets = {}
        self.frames = {}
        self.counts = {}
        self.corrupted = {}
        self.packet_types = {}
        self.expected = {}
        self.context = {}

    def __enter__(self):
        protocol = socket.htons(socket.ETH_P_ALL)
        try:
            for name, port in SWITCH_PORTS.items():
                with host_namespace(self.runtime.hosts[name]) as interface:
                    capture = socket.socket(
                        socket.AF_PACKET,
                        socket.SOCK_RAW,
                        protocol,
                    )
                    try:
                        capture.setblocking(False)
                        capture.bind((interface, 0))
                        membership = struct.pack(
                            "IHH8s",
                            socket.if_nametoindex(interface),
                            PACKET_MR_PROMISC,
                            0,
                            b"",
                        )
                        capture.setsockopt(
                            SOL_PACKET,
                            PACKET_ADD_MEMBERSHIP,
                            membership,
                        )
                        self.selector.register(
                            capture,
                            selectors.EVENT_READ,
                            port,
                        )
                    except BaseException:
                        capture.close()
                        raise
                    self.sockets[port] = capture
        except BaseException as error:
            self.__exit__(type(error), error, error.__traceback__)
            raise
        return self

    def __exit__(self, _exc_type, _exc_value, _traceback):
        errors = []
        for capture in self.sockets.values():
            try:
                self.selector.unregister(capture)
            except Exception as error:
                errors.append(f"unregister capture: {error}")
            try:
                capture.close()
            except OSError as error:
                errors.append(f"close capture: {error}")
        try:
            self.selector.close()
        except OSError as error:
            errors.append(f"close selector: {error}")
        self.sockets.clear()
        if errors:
            detail = "; ".join(errors)
            if _exc_value is not None:
                raise RuntimeError(
                    f"{_exc_value}; capture cleanup failed: {detail}"
                ) from _exc_value
            raise RuntimeError(detail)

    def register(self, frame, expected_ports, context):
        self.frames[frame.token] = frame
        self.counts[frame.token] = collections.Counter()
        self.corrupted[frame.token] = []
        self.packet_types[frame.token] = collections.Counter()
        self.expected[frame.token] = collections.Counter(expected_ports)
        self.context[frame.token] = context

    def _record(self, port, packet, packet_type):
        for token, frame in self.frames.items():
            if token not in packet:
                continue
            self.packet_types[token][(port, packet_type)] += 1
            if packet_type == socket.PACKET_OUTGOING:
                return
            self.counts[token][port] += 1
            if packet != frame.data:
                self.corrupted[token].append((port, packet))
            return

    def collect(self, duration):
        deadline = time.monotonic() + duration
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            events = self.selector.select(remaining)
            for key, _mask in events:
                while True:
                    try:
                        packet, address = key.fileobj.recvfrom(65535)
                    except BlockingIOError:
                        break
                    except OSError as error:
                        if error.errno == errno.ENETDOWN:
                            break
                        raise
                    self._record(key.data, packet, address[2])

    def drain(self):
        while True:
            events = self.selector.select(0)
            if not events:
                return
            for key, _mask in events:
                while True:
                    try:
                        packet, address = key.fileobj.recvfrom(65535)
                    except BlockingIOError:
                        break
                    except OSError as error:
                        if error.errno == errno.ENETDOWN:
                            break
                        raise
                    self._record(key.data, packet, address[2])

    def assert_exchange(
        self,
        test,
        runtime,
        host_name,
        frame,
        expected_ports,
        label,
        observation=0.25,
    ):
        context = (
            f"{label}: token={frame.token.hex()} src={frame.source} "
            f"dst={frame.destination} ingress={host_name} "
            f"ethertype=0x{frame.ether_type:04x}"
        )
        self.drain()
        self.assert_all(test)
        self.register(frame, expected_ports, context)
        send_frame(runtime.hosts[host_name], frame.data)
        self.collect(observation)
        self.assert_all(test)

    def assert_all(self, test):
        for token, expected in self.expected.items():
            observed = self.counts[token]
            detail = (
                f"{self.context[token]} expected={dict(expected)} "
                f"observed={dict(observed)} "
                f"packet_types={dict(self.packet_types[token])}"
            )
            test.assertEqual(observed, expected, detail)
            test.assertEqual(self.corrupted[token], [], detail)

    def assert_stable(self, test, duration=0.2):
        self.collect(duration)
        self.assert_all(test)


def send_frame(host, frame):
    with host_namespace(host) as interface:
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
            sender.bind((interface, 0))
            sent = sender.send(frame)
    if sent != len(frame):
        raise AssertionError(
            f"packet sender on {host.name} sent {sent} of {len(frame)} bytes"
        )


def wait_for_learned(test, runtime, mac, port, timeout=4.0):
    deadline = time.monotonic() + timeout
    last_detail = "no readback attempted"
    while True:
        result = runtime.query(
            "--expect-mac",
            mac,
            "--expect-port",
            str(port),
        )
        if result.returncode == 0:
            return
        last_detail = (result.stderr or result.stdout).strip()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            test.fail(
                f"learned-state timeout: expected {mac} -> port {port}; "
                f"last readback: {last_detail}"
            )
        time.sleep(min(0.05, remaining))


def assert_absent_for(test, runtime, mac, duration=0.6):
    deadline = time.monotonic() + duration
    attempts = 0
    while True:
        result = runtime.query("--expect-absent-mac", mac)
        attempts += 1
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            test.fail(f"unexpected learned state for {mac}: {detail}")
        remaining = deadline - time.monotonic()
        if remaining <= 0 and attempts >= 2:
            return
        time.sleep(min(0.05, max(remaining, 0.0)))


class RuntimeIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise unittest.SkipTest("runtime integration requires root privileges")

    def assert_clean_shutdown(self, runtime):
        self.assertTrue(runtime.cleanup_complete)
        self.assertFalse(runtime.runtime_dir.exists())
        self.assertIsNotNone(runtime.controller.poll())
        self.assertIsNotNone(runtime.bmv2.returncode())
        self.assertEqual(set(runtime.process_markers), {"controller", "BMv2"})
        for name, marker in runtime.process_markers.items():
            self.assertFalse(process_is_alive(marker), f"{name} process remains")
        self.assert_network_removed()

    def assert_network_removed(self):
        for port in CONTROL_PORTS:
            self.assertFalse(tcp_port_open(port), f"port {port} still listening")
        for name in SWITCH_PORTS:
            self.assertFalse((NETNS_DIR / name).exists(), f"{name} namespace remains")
        for interface in SWITCH_INTERFACES:
            with self.assertRaises(OSError):
                socket.if_nametoindex(interface)

    def test_cli_termination_during_switch_startup(self):
        with tempfile.TemporaryDirectory() as directory:
            with subprocess.Popen(
                [sys.executable, "-m", "network.run"],
                cwd=ROOT,
                env={**os.environ, "TMPDIR": directory},
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                text=True,
            ) as cli:
                # P4Net opens the switch log immediately before launching BMv2.
                started = wait_until(
                    lambda: any(Path(directory).glob("p4-l2-learning-*/s1.log"))
                    or cli.poll() is not None,
                    timeout=15,
                    interval=0.01,
                )
                running = cli.poll() is None
                cli.terminate()
                try:
                    output, _ = cli.communicate(timeout=30)
                except subprocess.TimeoutExpired:
                    cli.kill()
                    cli.communicate()
                    raise
                self.assertTrue(started and running, output)
                self.assertEqual(cli.returncode, 0, output)
                self.assertNotIn("Traceback", output)
                self.assertNotIn("RuntimeWarning", output)
                self.assertNotIn("p4net>", output)
            self.assertFalse(list(Path(directory).glob("p4-l2-learning-*")))
            self.assert_network_removed()

    def test_failure_path_cleans_owned_resources(self):
        runtime = LearningSwitchRuntime(ROOT)
        self.addCleanup(runtime.stop)
        runtime.device_config = runtime.runtime_dir / "missing.json"

        with self.assertRaisesRegex(RuntimeError, "read device config"):
            runtime.start()

        self.assert_clean_shutdown(runtime)

    def test_controller_log_failure_cleans_running_network(self):
        runtime = LearningSwitchRuntime(ROOT)
        self.addCleanup(runtime.stop)
        (runtime.runtime_dir / "controller.log").mkdir()

        with self.assertRaisesRegex(RuntimeError, "controller.log") as raised:
            runtime.start()

        self.assertIsInstance(raised.exception.__cause__, IsADirectoryError)
        self.assertIsNone(runtime.controller)
        self.assertIsNotNone(runtime.bmv2.returncode())
        self.assertTrue(runtime.cleanup_complete)
        self.assertFalse(runtime.runtime_dir.exists())
        self.assert_network_removed()

    def test_query_reports_controller_exit_without_repeating_it_at_shutdown(self):
        runtime = LearningSwitchRuntime(ROOT)
        with runtime:
            runtime.controller.kill()
            self.assertEqual(runtime.controller.wait(timeout=5), -signal.SIGKILL)
            with self.assertRaisesRegex(
                RuntimeError, "controller exited unexpectedly with status -9"
            ) as raised:
                runtime.query("--verify-only")

        self.assertIn("controller ready", str(raised.exception))
        self.assert_clean_shutdown(runtime)

    def test_switch_exit_prevents_traffic_and_still_cleans_up(self):
        runtime = LearningSwitchRuntime(ROOT)
        self.addCleanup(runtime.stop)
        runtime.start(enable_links=False)
        runtime.bmv2.kill()
        self.assertEqual(runtime.bmv2.returncode(), -signal.SIGKILL)
        self.assertIsNone(runtime.controller.poll())

        with self.assertRaisesRegex(RuntimeError, "BMv2 exited unexpectedly"):
            runtime.enable_links()
        self.assertFalse(runtime.links_enabled)
        with self.assertRaisesRegex(RuntimeError, "BMv2 exited unexpectedly"):
            runtime.query("--verify-only")

        runtime.stop()
        self.assert_clean_shutdown(runtime)

    def test_failed_link_activation_disables_hosts_and_allows_retry(self):
        runtime = LearningSwitchRuntime(ROOT)
        self.addCleanup(runtime.stop)
        runtime.start(enable_links=False)
        host = runtime.hosts["h3"]
        interface = host_interface(host)
        host.exec(["ip", "link", "set", "dev", interface, "name", "renamed0"])
        try:
            with self.assertRaisesRegex(RuntimeError, "h3: ip link set .* up"):
                runtime.enable_links()
            self.assertEqual(runtime.pending_link_rollbacks, ("h3",))
            with self.assertRaisesRegex(RuntimeError, "link rollback failed: h3"):
                runtime.enable_links()
            self.assertEqual(runtime.pending_link_rollbacks, ("h3",))
        finally:
            host.exec(["ip", "link", "set", "dev", "renamed0", "name", interface])

        for enabled in (False, True):
            if enabled:
                runtime.enable_links()
                self.assertFalse(runtime.pending_link_rollbacks)
            self.assertEqual(runtime.links_enabled, enabled)
            for name, host in runtime.hosts.items():
                link = host.exec(
                    ["ip", "-j", "link", "show", "dev", host_interface(host)],
                    capture_output=True,
                )
                (info,) = json.loads(link.stdout)
                self.assertEqual("UP" in info["flags"], enabled, name)

        runtime.stop()
        self.assert_clean_shutdown(runtime)

    def test_external_controller_and_host_links(self):
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        handlers = [signal.getsignal(sig) for sig in signals]
        runtime = LearningSwitchRuntime(ROOT)
        try:
            runtime.start(enable_links=False)
            self.assertEqual([signal.getsignal(sig) for sig in signals], handlers)
            self.assertTrue(runtime.network.external_controller)
            switch = runtime.bmv2
            self.assertEqual(switch.device_id, 2)
            self.assertEqual(switch.grpc_address, "127.0.0.1:50052")
            self.assertEqual(switch.thrift_port, 9091)
            args = Path(f"/proc/{switch.pid}/cmdline").read_bytes().split(b"\0")
            self.assertIn(b"--no-p4", args)
            self.assertEqual(
                [args[i + 1] for i, arg in enumerate(args) if arg == b"-i"],
                [f"{port}@s1-eth{port}".encode() for port in range(1, 5)],
            )

            for enabled in (False, True):
                if enabled:
                    runtime.enable_links()
                for name, host in runtime.hosts.items():
                    self.assertTrue(host.namespace.exists)
                    self.assertEqual(host.namespace.name, name)
                    link = host.exec(
                        ["ip", "-j", "addr", "show", "dev", host_interface(host)],
                        capture_output=True,
                    )
                    (info,) = json.loads(link.stdout)
                    port = SWITCH_PORTS[name]
                    self.assertEqual("UP" in info["flags"], enabled, name)
                    self.assertEqual(info["address"], f"00:00:00:00:00:{port:02x}")
                    self.assertEqual(
                        [(ip["local"], ip["prefixlen"]) for ip in info["addr_info"]],
                        [(f"10.0.0.{port}", 24)],
                    )
                    neighbors = host.exec(["ip", "-j", "neigh"], capture_output=True)
                    self.assertEqual(json.loads(neighbors.stdout), [], name)
            verification = runtime.query("--verify-only")
            self.assertEqual(verification.returncode, 0, verification.stderr)
            results = runtime.network.pingall()
            self.assertEqual(len(results), 12)
            self.assertTrue(all(results.values()), results)
            for port in SWITCH_PORTS.values():
                wait_for_learned(self, runtime, f"00:00:00:00:00:{port:02x}", port)
        finally:
            runtime.stop()

        self.assert_clean_shutdown(runtime)

    def test_learning_flooding_moves_and_transparency(self):
        runtime = LearningSwitchRuntime(ROOT)
        try:
            runtime.start(enable_links=False)
            runtime.enable_links()
            with PortCapture(runtime) as capture:
                initial = custom_frame("initial-unknown", MAC1, MAC2)
                capture.assert_exchange(
                    self, runtime, "h1", initial, [2, 3, 4], "initial unknown unicast"
                )
                wait_for_learned(self, runtime, MAC1, 1)

                reverse = ipv4_frame("reverse-known", MAC2, MAC1)
                capture.assert_exchange(
                    self, runtime, "h2", reverse, [1], "reverse known unicast"
                )
                wait_for_learned(self, runtime, MAC2, 2)

                second = custom_frame("second-known", MAC1, MAC2, 0x88B6)
                capture.assert_exchange(
                    self, runtime, "h1", second, [2], "second forward known unicast"
                )

                broadcast = arp_frame(
                    "broadcast", MAC3, "ff:ff:ff:ff:ff:ff"
                )
                capture.assert_exchange(
                    self, runtime, "h3", broadcast, [1, 2, 4], "broadcast flood"
                )
                wait_for_learned(self, runtime, MAC3, 3)
                assert_absent_for(self, runtime, "ff:ff:ff:ff:ff:ff", 0.2)

                multicast = custom_frame(
                    "ethernet-multicast", MAC4, MULTICAST_DESTINATION, 0x86DD
                )
                capture.assert_exchange(
                    self,
                    runtime,
                    "h4",
                    multicast,
                    [1, 2, 3],
                    "Ethernet multicast flood",
                )
                wait_for_learned(self, runtime, MAC4, 4)
                assert_absent_for(self, runtime, MULTICAST_DESTINATION, 0.2)

                same_port = custom_frame("same-port", MAC3, MAC3)
                capture.assert_exchange(
                    self, runtime, "h3", same_port, [], "same-port known destination"
                )

                for sequence in range(3):
                    duplicate = custom_frame(
                        f"duplicate-{sequence}", MAC1, MAC2, 0x9000 + sequence
                    )
                    capture.assert_exchange(
                        self,
                        runtime,
                        "h1",
                        duplicate,
                        [2],
                        f"stable known unicast {sequence}",
                    )
                wait_for_learned(self, runtime, MAC1, 1)

                moved = custom_frame(
                    "mac-move", MAC1, "00:00:00:00:00:99", 0x88B7
                )
                capture.assert_exchange(
                    self, runtime, "h3", moved, [1, 2, 4], "MAC move trigger"
                )
                wait_for_learned(self, runtime, MAC1, 3)

                moved_destination = custom_frame(
                    "moved-destination", MAC2, MAC1, 0x88B8
                )
                capture.assert_exchange(
                    self,
                    runtime,
                    "h2",
                    moved_destination,
                    [3],
                    "unicast after MAC move",
                )

                stable_move = custom_frame("stable-move", MAC1, MAC2, 0x88B9)
                capture.assert_exchange(
                    self,
                    runtime,
                    "h3",
                    stable_move,
                    [2],
                    "stable forwarding after MAC move",
                )
                wait_for_learned(self, runtime, MAC1, 3)

                invalid_source = custom_frame(
                    "invalid-multicast-source",
                    INVALID_MULTICAST_SOURCE,
                    MAC2,
                    0x88BA,
                )
                capture.assert_exchange(
                    self,
                    runtime,
                    "h4",
                    invalid_source,
                    [],
                    "invalid multicast source",
                )
                assert_absent_for(self, runtime, INVALID_MULTICAST_SOURCE)

                zero_source = custom_frame(
                    "invalid-zero-source", ZERO_SOURCE, MAC2, 0x88BB
                )
                capture.assert_exchange(
                    self, runtime, "h4", zero_source, [], "invalid zero source"
                )
                assert_absent_for(self, runtime, ZERO_SOURCE)

                for mac, port in ((MAC1, 3), (MAC2, 2), (MAC3, 3), (MAC4, 4)):
                    wait_for_learned(self, runtime, mac, port)
                capture.assert_stable(self)
                runtime.ensure_running()
        finally:
            runtime.stop()

        self.assert_clean_shutdown(runtime)


def main():
    interrupted = False

    def terminate(_signal_number, _frame):
        nonlocal interrupted
        if interrupted:
            return
        interrupted = True
        raise KeyboardInterrupt

    handled = (signal.SIGTERM, signal.SIGHUP)
    previous = {
        signal_number: signal.signal(signal_number, terminate)
        for signal_number in handled
    }
    try:
        unittest.main(verbosity=2)
    finally:
        for signal_number, handler in previous.items():
            signal.signal(signal_number, handler)


if __name__ == "__main__":
    configure_namespace_processes()
    main()
