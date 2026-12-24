"""Scenario 11: no answer. The SYN is dropped on the way, without a word.

A server listens on the port, but every packet to it is discarded, as a firewall
that drops silently would do. The client's kernel sends the SYN again and again,
and finally reports a timeout. This run takes a little over two minutes.
"""

import tcplab
from tcplab import Drop, require

# The Linux defaults since 6.5, written out because the timing depends on them. The
# linear retries come on top of the others: 4 + 6 = 10 retries.
SYSCTLS = {"net.ipv4.tcp_syn_retries": "6", "net.ipv4.tcp_syn_linear_timeouts": "4"}


def fault(packet):
    if packet.to_receiver:
        return Drop


def check(sender, receiver, faults, counters, states, client):
    require(all("S" in f["flags"] and f["from_sender"] for f in sender),
            "the capture holds more than SYNs")
    tries = 1 + sum(int(value) for value in SYSCTLS.values())
    require(len(sender) == tries, f"{len(sender)} SYNs, not {tries}")
    require(not receiver, "a packet reached the server")
    require(len({f["seq"] for f in sender}) == 1, "a retry used another sequence number")
    require(client["error"].startswith("ETIMEDOUT"), f"the client got {client['error']}")
    times = [f["ms"] for f in sender]
    return {
        "SYNs sent": len(sender),
        "sent at (s)": [round(t / 1000, 2) for t in times],
        "gaps (s)": [round((b - a) / 1000, 2) for a, b in zip(times, times[1:])],
        "client was told": client["error"],
        "client waited (s)": round(client["after_ms"] / 1000, 2),
        "last SYN to giving up (s)": round((client["after_ms"] - times[-1]) / 1000, 2),
        "client states seen": states.visited("sender"),
        "server states seen": sorted({row[2] for row in states.rows if row[1] == "receiver"}),
    }


if __name__ == "__main__":
    tcplab.main(
        name="no-answer",
        summary="Every packet to the server is dropped silently.",
        conversation=lambda: tcplab.attempt(listening=True),
        fault=fault,
        check=check,
        sysctls=SYSCTLS,
        states=True,
    )
