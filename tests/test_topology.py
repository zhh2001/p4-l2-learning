import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from network.topology import (
    P4RUNTIME_ADDRESS,
    SWITCH_INTERFACES,
    create_network,
    create_topology,
)


class TopologyTest(unittest.TestCase):
    def setUp(self):
        self.topology = create_topology()
        self.topology.validate()

    def test_four_hosts_have_fixed_addresses(self):
        hosts = self.topology.hosts
        self.assertEqual(set(hosts), {"h1", "h2", "h3", "h4"})
        for port in range(1, 5):
            host = hosts[f"h{port}"]
            self.assertEqual(host.ip, f"10.0.0.{port}/24")
            self.assertEqual(host.mac, f"00:00:00:00:00:{port:02x}")
            self.assertIsNone(host.ip6)
            self.assertIsNone(host.default_route)

    def test_links_bind_each_host_to_its_switch_port(self):
        self.assertEqual(len(self.topology.links), 4)
        ports = self.topology.port_assignments("s1")
        self.assertEqual(set(ports), {1, 2, 3, 4})
        for port, endpoint in ports.items():
            self.assertEqual(endpoint.node, f"h{port}")
            self.assertEqual(endpoint.port, 0)
            self.assertEqual(endpoint.iface_name, f"h{port}-eth0")
        self.assertEqual(
            {link.b.iface_name for link in self.topology.links},
            set(SWITCH_INTERFACES),
        )

    def test_switch_uses_controller_endpoints(self):
        self.assertEqual(list(self.topology.switches), ["s1"])
        switch = self.topology.switches["s1"]
        self.assertEqual(switch.arch, "v1model")
        self.assertEqual(switch.device_id, 2)
        self.assertEqual(switch.grpc_port, 50052)
        self.assertEqual(switch.thrift_port, 9091)
        self.assertEqual(P4RUNTIME_ADDRESS, "127.0.0.1:50052")
        self.assertIsNone(switch.cpu_port)

    def test_pipeline_and_arbitration_belong_to_external_controller(self):
        with TemporaryDirectory() as directory:
            network = create_network(Path(directory))
            self.assertTrue(network.external_controller)
            self.assertIsNone(network.topology.switches["s1"].p4_src)
            self.assertFalse(network.is_running)


if __name__ == "__main__":
    unittest.main()
