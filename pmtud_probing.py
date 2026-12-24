"""Scenario 7: the black hole of scenario 6, with tcp_mtu_probing turned on.

The sender still gets no ICMP. After repeated timeouts it suspects the packet
size and tries smaller segments by itself (RFC 4821).
"""

import tcplab
from pmtud import FAR_MTU, HELLO, conversation
from pmtud_black_hole import fault
from tcplab import data_frames, require


def check(sender, receiver, faults, counters):
    require(faults, "the router sent no ICMP to block")
    require(not [f for f in sender if f["icmp"]], "ICMP reached the sender")
    big = [f for f in data_frames(sender) if f["ip_len"] > FAR_MTU]
    small = [f for f in data_frames(sender)
             if f["ip_len"] <= FAR_MTU and f["len"] != len(HELLO)]
    require(big and small, "the segment size never changed")
    return {
        "large segments sent": [f["frame"] for f in big],
        "first smaller segment": f"frame {small[0]['frame']}, {small[0]['len']} bytes",
        "first large to first smaller (ms)": round(small[0]["ms"] - big[0]["ms"], 1),
        "segment sizes used": sorted({f["len"] for f in data_frames(sender)}),
        "ICMP messages blocked": len(faults),
        "kernel timeouts": counters["sender"].get("TcpExt.TCPTimeouts", 0),
    }


if __name__ == "__main__":
    tcplab.main(
        name="pmtud-probing",
        summary=f"The router's outgoing MTU is {FAR_MTU}, its ICMP is dropped, and the "
                "sender has tcp_mtu_probing=1.",
        conversation=conversation,
        fault=fault,
        check=check,
        far_mtu=FAR_MTU,
        sysctls={"net.ipv4.tcp_mtu_probing": "1", "net.ipv4.tcp_base_mss": "1024",
                 "net.ipv4.tcp_retries1": "3"},
    )
