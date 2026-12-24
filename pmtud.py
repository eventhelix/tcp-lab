"""Scenario 5: path MTU discovery works.

The router's outgoing link takes at most 1400 bytes. It drops the sender's
1500-byte packets and says so with ICMP Fragmentation Needed, and the sender
switches to smaller segments.
"""

import socket

import tcplab
from tcplab import data_frames, require

SEGMENTS = 4
FAR_MTU = 1400
HELLO, READY, SAVED = b"UPLOAD report.txt\n", b"READY\n", b"SAVED\n"


def conversation():
    """A small request and answer first, then an upload in full-size segments."""
    data = tcplab.payload(SEGMENTS)

    def send(client):
        client.sendall(HELLO)
        require(tcplab.read_exactly(client, len(READY)) == READY, "wrong reply")
        client.sendall(data)
        require(tcplab.read_exactly(client, len(SAVED)) == SAVED, "wrong reply")
        client.shutdown(socket.SHUT_WR)
        tcplab.read_to_end(client)

    def receive(connection):
        require(tcplab.read_exactly(connection, len(HELLO)) == HELLO, "wrong request")
        connection.sendall(READY)
        require(tcplab.read_exactly(connection, len(data)) == data,
                "the data did not arrive intact")
        connection.sendall(SAVED)
        tcplab.read_to_end(connection)

    tcplab.converse(send, receive)


def check(sender, receiver, faults, counters):
    require(not faults, "the wire interfered")
    icmp = [f for f in sender if f["icmp"] == (3, 4)]
    require(icmp, "no ICMP Fragmentation Needed reached the sender")
    require({f["icmp_mtu"] for f in icmp} == {FAR_MTU}, "ICMP names another MTU")
    big = [f for f in data_frames(sender) if f["ip_len"] > FAR_MTU]
    small = [f for f in data_frames(sender)
             if f["ip_len"] <= FAR_MTU and f["len"] != len(HELLO)]
    require(big and small, "the segment size never changed")
    require(max(f["ip_len"] for f in data_frames(receiver)) <= FAR_MTU,
            "an oversized packet got through")
    require(big[-1]["frame"] < small[0]["frame"], "a large segment followed a small one")
    return {
        "oversized segments": [f["frame"] for f in big],
        "ICMP Fragmentation Needed": [f["frame"] for f in icmp],
        "ICMP source": icmp[0]["src"], "ICMP next-hop MTU": FAR_MTU,
        "first smaller segment": f"frame {small[0]['frame']}, {small[0]['len']} bytes",
        "first oversized to first smaller (ms)": round(small[0]["ms"] - big[0]["ms"], 3),
        "first ICMP to first smaller (ms)": round(small[0]["ms"] - icmp[0]["ms"], 3),
        "largest packet at the receiver": max(f["ip_len"] for f in data_frames(receiver)),
    }


if __name__ == "__main__":
    tcplab.main(
        name="pmtud",
        summary=f"The router's outgoing MTU is {FAR_MTU}; its ICMP reaches the sender.",
        conversation=conversation,
        fault=lambda packet: None,
        check=check,
        far_mtu=FAR_MTU,
    )
