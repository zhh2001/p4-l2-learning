# P4 reactive L2 learning switch

This project implements an Ethernet learning bridge in P4_16 on BMv2 `simple_switch_grpc`. [P4Net](https://github.com/zhh2001/p4net) creates the single-switch network. A Go controller learns MAC locations from digests and programs the switch through P4Runtime. Frames stay in the data plane throughout learning and forwarding.

## Topology

```text
             h2
              |
              2
              |
    h1 --1-- s1 --3-- h3
              |
              4
              |
             h4
```

| Host | Switch port | MAC address | IPv4 address |
| --- | ---: | --- | --- |
| h1 | 1 | `00:00:00:00:00:01` | `10.0.0.1/24` |
| h2 | 2 | `00:00:00:00:00:02` | `10.0.0.2/24` |
| h3 | 3 | `00:00:00:00:00:03` | `10.0.0.3/24` |
| h4 | 4 | `00:00:00:00:00:04` | `10.0.0.4/24` |

The four hosts share one broadcast domain and start with empty ARP caches. The first ping triggers ARP flooding and MAC learning.

## Data plane

The parser extracts only the Ethernet destination, source, and EtherType. Ethernet addresses are not rewritten, and the remaining frame is carried unchanged for IPv4, IPv6, ARP, custom EtherTypes, and arbitrary payloads. This is an L2 bridge: it does not parse IP, decrement TTL, or update IP checksums.

Two P4Runtime tables hold learned state:

- `source_location` matches `(src_mac, ingress_port)`. A hit suppresses another digest; a miss emits `mac_learn_digest_t { src_mac, ingress_port }`. Including the ingress port makes a source appearing on a new port generate a digest.
- `destination_mac` matches `dst_mac`. A hit selects one egress port, while the default action floods an unknown unicast destination.

Broadcast and Ethernet multicast destinations are always flooded. Flooding sets BMv2 PRE multicast group 1, whose replicas are exactly ports 1, 2, 3, and 4. The egress pipeline drops a replica when its egress port equals the ingress port. The same check drops a known destination learned on the packet's ingress port, so frames are never reflected to their source segment.

A multicast source address or the all-zero source address is invalid. Such a frame is dropped before destination processing and does not generate a digest.

## Reactive learning

At startup the controller becomes P4Runtime primary, installs and reads back the pipeline, programs and verifies the PRE group, confirms that both learned tables are empty, and configures the digest. The DigestEntry uses `max_list_size=1`, `max_timeout_ns=0`, and `ack_timeout_ns=1000000000` for low-latency single-item delivery.

For each DigestList, the controller verifies the P4Info digest ID, decodes every member, and validates the unicast source and bridge port. A new source installs both `(MAC, port)` in `source_location` and `MAC -> port` in `destination_mac`. The controller reads the entries back, then sends a DigestListAck containing the exact digest ID and list ID.

Repeated learning on the same port is idempotent. When a MAC moves, the controller updates its destination entry, removes the old source-location entry, installs the new source-location entry, and verifies that only the new port remains authoritative.

A basic exchange converges as follows:

```text
first h1 -> h2:
    unknown destination
    flood
    learn h1

h2 -> h1:
    known h1
    unicast
    learn h2

second h1 -> h2:
    known h2
    unicast
```

## Prerequisites

- Linux with network namespaces, veth pairs and root access through `sudo`
- GNU Make, `p4c-bm2-ss` and BMv2 `simple_switch_grpc`
- Go 1.25 as selected by `go.mod`
- Python 3.12 or later with `venv` and `pip` (the packet tests use `os.setns`)
- `ip`, `ping`, `ethtool` and `sysctl`

Install P4Net, pyroute2 and Scapy in a project virtual environment as a regular user.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Make uses `.venv/bin/python` when present and falls back to `python3`. To use another environment, pass `PYTHON=/path/to/venv/bin/python` to Make. The same interpreter runs the unit tests and the privileged network commands.

Go modules pin P4Runtime v1.5.0 and `github.com/zhh2001/p4runtime-go-controller` v1.1.1. The runtime needs the namespace names `h1` through `h4`, switch interfaces `s1-eth1` through `s1-eth4`, P4Runtime endpoint `127.0.0.1:50052` and Thrift port 9091. The switch uses device ID 2.

## Build and run

Build the P4 pipeline and controller.

```sh
make build
```

Generated P4Info, BMv2 JSON, and the controller binary are placed in the ignored `build/` directory.

Start the network and enter the P4Net shell.

```sh
make run
```

P4Net starts BMv2 with `--no-p4` in external controller mode. The runtime takes the host interfaces down before starting the Go controller. Once the controller reports readiness, a separate `--verify-only` query checks the pipeline, multicast group, digest configuration and empty learning tables. The runtime then enables the hosts and opens the shell.

```text
p4net> hosts
p4net> switches
p4net> h1 ping h2
p4net> h1 cmd ip neigh
p4net> pingall
p4net> exit
```

`pingall` checks all 12 directed host pairs. The runtime starts P4Net in a worker thread and uses a Python fork server for pyroute2 namespace helpers. This leaves signal handling with the main thread. Exiting stops the Go controller first, then P4Net stops BMv2 and removes the links and namespaces. The runtime deletes the temporary logs and shell history.

## Tests

Run the complete suite from the repository root.

```sh
make test
```

The target compiles P4 with warnings treated as errors, builds and tests the Go controller, runs `go vet`, checks Python syntax and runs the Python unit tests. It then uses `sudo` to run `tests/integration.py` against a live P4Net topology with BMv2 and the Go controller.

Packet tests verify exact output multiplicity and frame bytes for unknown unicast, broadcast, Ethernet multicast, known unicast, same-port pruning, MAC moves, invalid sources, IPv4, ARP, and custom EtherTypes. Learning convergence is synchronized by polling actual P4Runtime table readback. The suite also checks duplicate suppression, stale source-location removal, DigestListAck logic, exact PRE and DigestEntry state, normal cleanup, and startup-failure cleanup.

Remove build output and Python caches while keeping the virtual environment.

```sh
make clean
```

## Limitations

This is a v1model/BMv2 single-switch reference implementation with one fixed four-port broadcast domain. MAC aging is not implemented; learned entries remain until a move or runtime reset. VLANs, 802.1Q, STP, and other loop prevention are not implemented. It does not route IP or provide multi-switch operation.
