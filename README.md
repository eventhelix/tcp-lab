# TCP lab: connections, network problems, and congestion control you can rerun

"Is it the network?" This lab answers with packets. Each script stages one TCP
connection between two real Linux TCP stacks, captures both ends, and checks that
the capture shows what it claims.

The captures are ready to open in Wireshark. You don't have to run anything.

## The scenarios

How a connection opens, closes, or fails to open:

| Script | What happens | What the client's program is told |
|---|---|---|
| [`connection.py`](connection.py) | Handshake, request, response, and a close with a FIN from each end | Nothing went wrong |
| [`half_close.py`](half_close.py) | The client sends its FIN and keeps receiving data | Nothing went wrong |
| [`connection_refused.py`](connection_refused.py) | No program listens on the port, so the server's host answers the SYN with RST, ACK | `Connection refused` |
| [`no_answer.py`](no_answer.py) | Every SYN is dropped silently; the client retries for over two minutes | `Connection timed out` |
| [`connection_reset.py`](connection_reset.py) | The server aborts halfway through its response, with a RST and no FIN | `Connection reset by peer` |

What can go wrong once it is open:

| Script | What goes wrong | Where the fault is |
|---|---|---|
| [`fast_retransmit.py`](fast_retransmit.py) | One segment is lost in mid-transfer; three duplicate ACKs bring a quick resend | Network |
| [`tail_loss.py`](tail_loss.py) | The last segment is lost, so no duplicate ACK can report it | Network |
| [`reordering.py`](reordering.py) | One segment arrives late; the sender resends it, though nothing was lost | Network, but not loss |
| [`zero_window.py`](zero_window.py) | The receiving application stops reading, and its window closes | Receiving application |
| [`pmtud.py`](pmtud.py) | Nothing: a smaller MTU on the path is reported by ICMP, and the sender adapts | Nobody |
| [`pmtud_black_hole.py`](pmtud_black_hole.py) | The same path with the ICMP message blocked; full-size segments vanish | Network |
| [`pmtud_probing.py`](pmtud_probing.py) | The same black hole, but the sender finds a smaller size by itself (`tcp_mtu_probing=1`) | Network |

How the sender finds a safe speed, and what it does after a loss:

| Script | What happens | What the window does |
|---|---|---|
| [`slow_start.py`](slow_start.py) | A clean path, nothing lost | Doubles every round trip until HyStart stops it |
| [`reno_one_loss.py`](reno_one_loss.py) | One segment is lost, with Reno | Halves, then grows by one segment per round trip |
| [`cubic_one_loss.py`](cubic_one_loss.py) | The same loss, with CUBIC | Falls to 70%, then follows a cubic curve |
| [`timeout.py`](timeout.py) | Everything in flight is lost, with Reno | Falls to one segment, then doubles again |

These four use a path with 100 ms of delay each way, and larger socket buffers than the
Linux defaults, so that only the congestion window limits the sender.

## The captures

Each folder in [`captures/`](captures/) holds these files:

- `<name>-sender.pcapng` and `<name>-receiver.pcapng`: the same connection seen
  from each end. Both use one clock, so you can compare their times. A segment
  that is in the sender's file and not in the receiver's was lost on the way.
- `<name>.json`: the kernel version, the TCP settings, the fault that was
  injected, the kernel's own TCP counters, and the result of the check.
- `<name>-states.txt` (connection scenarios only): the TCP state of both hosts, as
  `ss` printed it every few milliseconds. A state such as TIME-WAIT is in the host,
  not in any packet, so the capture alone can't prove it.
- `<name>-tcpinfo.csv` (congestion control scenarios only): the sender's own
  `TCP_INFO`, read about once a millisecond. It holds the congestion window (`cwnd`), the
  slow start threshold (`ssthresh`, empty until something sets it), and the smoothed
  round-trip time. Windows are in segments. No packet carries these values.

In the connection scenarios, the sender is the client and the receiver is the server.

## The network

```text
sender ------ wire (Python) ------ router ------ receiver
192.0.2.10                 192.0.2.1 | 198.51.100.1    198.51.100.20
```

The sender, router, and receiver are Linux network namespaces that run the
kernel's own TCP/IP. The wire is a small Python bridge. It delays every frame by
20 ms each way (100 ms in the congestion control scenarios), limits the rate to
10 Mbit/s, and drops or holds the packets that the scenario names. It never creates
or changes a packet.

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
| `--no-fault` | Leaves the wire's fault out and saves nothing. The check should then fail. It has no effect where the cause isn't on the wire: `zero_window.py`, `pmtud.py`, `slow_start.py`, and every connection scenario but `no_answer.py` |

A run that doesn't show its problem fails its check and saves nothing. Another
kernel version may behave differently, and then a check can fail for a good
reason.

## The clock

The packets are stamped with the system clock. If time synchronization makes that
clock jump or run fast, the capture shows intervals that never happened. So each
script compares the clock with the raw hardware counter, and saves nothing if it
jumps by 2 ms or is off by more than 0.2%.

Under WSL 2, two time services can compete: WSL's own and Ubuntu's
`systemd-timesyncd`. On the recording machine, the clock then ran up to 8% fast and
jumped back about 1.4 seconds every half minute. Stopping Ubuntu's service cured it,
after about a minute:

```bash
sudo systemctl stop systemd-timesyncd    # start it again afterward
```

Keep a WSL window open from then until the recording ends. WSL shuts an idle
distribution down, and the service comes back when the distribution restarts.

The seven captures of network problems were recorded before this check existed.
Their clocks don't jump, but their intervals could be a few percent off real time.

## License

- Scripts: [MIT](LICENSE).
- Captures: [CC BY 4.0](captures/LICENSE). Credit EventHelix and link to this
  repository.

Made by [EventHelix](https://www.eventhelix.com/).
