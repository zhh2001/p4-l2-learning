from p4net import Network
from p4net.topo import Topology


GRPC_PORT = 50052
THRIFT_PORT = 9091
DEVICE_ID = 2
P4RUNTIME_ADDRESS = f"127.0.0.1:{GRPC_PORT}"
SWITCH_PORTS = {f"h{port}": port for port in range(1, 5)}
SWITCH_INTERFACES = tuple(f"s1-eth{port}" for port in SWITCH_PORTS.values())


def create_topology():
    topology = Topology()
    switch = topology.add_switch(
        "s1",
        device_id=DEVICE_ID,
        grpc_port=GRPC_PORT,
        thrift_port=THRIFT_PORT,
    )
    for name, port in SWITCH_PORTS.items():
        host = topology.add_host(
            name,
            ip=f"10.0.0.{port}/24",
            mac=f"00:00:00:00:00:{port:02x}",
        )
        topology.add_link(host, switch, port_a=0, port_b=port)
    return topology


def create_network(runtime_dir):
    return Network(
        create_topology(),
        external_controller=True,
        log_dir=runtime_dir,
    )


def host_interface(host):
    (interface,) = host.interfaces
    return interface
