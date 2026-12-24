# TCP lab: network problems you can rerun

"Is it the network?" This lab answers with packets. Each script stages one TCP
problem between two real Linux TCP stacks, captures both ends, and checks that
the capture shows what it claims.

The captures are ready to open in Wireshark. You don't have to run anything.

| Script | What goes wrong | Where the fault is |
|---|---|---|
| [`fast_retransmit.py`](fast_retransmit.py) | One segment is lost in mid-transfer; three duplicate ACKs bring a quick resend | Network |
| [`tail_loss.py`](tail_loss.py) | The last segment is lost, so no duplicate ACK can report it | Network |
| [`reordering.py`](reordering.py) | One segment arrives late; the sender resends it, though nothing was lost | Network, but not loss |
| [`zero_window.py`](zero_window.py) | The receiving application stops reading, and its window closes | Receiving application |
| [`pmtud.py`](pmtud.py) | Nothing: a smaller MTU on the path is reported by ICMP, and the sender adapts | Nobody |
| [`pmtud_black_hole.py`](pmtud_black_hole.py) | The same path with the ICMP message blocked; full-size segments vanish | Network |
| [`pmtud_probing.py`](pmtud_probing.py) | The same black hole, but the sender finds a smaller size by itself (`tcp_mtu_probing=1`) | Network |

## The captures

Each folder in [`captures/`](captures/) holds three files:

- `<name>-sender.pcapng` and `<name>-receiver.pcapng`: the same connection seen
  from each end. Both use one clock, so you can compare their times. A segment
  that is in the sender's file and not in the receiver's was lost on the way.
- `<name>.json`: the kernel version, the TCP settings, the fault that was
  injected, the kernel's own TCP counters, and the result of the check.

## The network

```text
sender ------ wire (Python) ------ router ------ receiver
192.0.2.10                 192.0.2.1 | 198.51.100.1    198.51.100.20
```

The sender, router, and receiver are Linux network namespaces that run the
kernel's own TCP/IP. The wire is a small Python bridge. It delays every frame by
20 ms each way, limits the rate to 10 Mbit/s, and drops or holds the one packet
that the scenario names. It never creates or changes a packet.

The traffic is staged. The packets show what this Linux kernel does under these
settings; timings hold for this setup only. The two address ranges are reserved
for documentation (RFC 5737).

## Run it yourself

You need Linux, Python 3.12 or later, and `ip`, `ethtool`, `tcpdump`, `tshark`,
and `editcap`. On Ubuntu:

```bash
sudo apt install iproute2 ethtool tcpdump tshark
python3 fast_retransmit.py --dry-run
```

Root isn't needed where unprivileged user namespaces are allowed. The recordings
were made on Ubuntu 24.04 under WSL 2; other systems are untested.

| Option | Effect |
|---|---|
| *(none)* | Records, checks, and replaces the files in `captures/` |
| `--dry-run` | Records and checks, but saves nothing |
| `--no-fault` | Leaves the wire's fault out and saves nothing. The check should then fail. It has no effect on `zero_window.py` and `pmtud.py`, whose causes aren't on the wire |

A run that doesn't show its problem fails its check and saves nothing. Another
kernel version may behave differently, and then a check can fail for a good
reason.

## License

- Scripts: [MIT](LICENSE).
- Captures: [CC BY 4.0](captures/LICENSE). Credit EventHelix and link to this
  repository.

Made by [EventHelix](https://www.eventhelix.com/).
