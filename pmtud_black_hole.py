"""Scenario 6: a path MTU discovery black hole.

The same path as scenario 5, but the router's ICMP message is dropped, as a
firewall that blocks all ICMP would do. The handshake and a small request get
through. Full-size segments never do, and nothing tells the sender why.
"""

import socket
import struct

import tcplab
from pmtud import FAR_MTU, HELLO, READY, SEGMENTS
from tcplab import Drop, data_frames, require

PATIENCE = 8.0  # seconds before the sending application gives up


def fault(packet):
    if packet.protocol == 1:
        return Drop


def conversation():
    def send(client):
        client.sendall(HELLO)
        require(tcplab.read_exactly(client, len(READY)) == READY, "wrong reply")
        client.sendall(tcplab.payload(SEGMENTS))
        client.settimeout(PATIENCE)
        try:
            client.recv(1)
            raise tcplab.CheckFailed("the upload finished; this path is no black hole")
        except TimeoutError:
            # Linger 0: close with a reset, as an aborting application does.
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            client.close()

    def receive(connection):
        tcplab.read_exactly(connection, len(HELLO))
        connection.sendall(READY)
        try:
            got = connection.recv(65536)
            raise tcplab.CheckFailed(f"{len(got)} bytes of the upload arrived")
        except ConnectionResetError:
            pass

    tcplab.converse(send, receive)


def check(sender, receiver, faults, counters):
    require(faults, "the router sent no ICMP to block")
    require(not [f for f in sender if f["icmp"]], "ICMP reached the sender")
    big = [f for f in data_frames(sender) if f["ip_len"] > FAR_MTU]
    require(not [f for f in data_frames(receiver) if f["ip_len"] > FAR_MTU],
            "an oversized packet got through")
    require([f["len"] for f in data_frames(receiver)] == [len(HELLO)],
            "more than the small request got through")
    first = big[0]["seq"]
    tries = [f for f in big if f["seq"] == first]
    require(len(tries) >= 4, f"only {len(tries)} tries of the first large segment")
    return {
        "small request": f"frame {data_frames(sender)[0]['frame']} got through",
        "large segments sent": [f["frame"] for f in big],
        "large segments that arrived": 0,
        "tries of seq %d" % first: [f["frame"] for f in tries],
        "gaps between tries (ms)": [round(b["ms"] - a["ms"], 1)
                                    for a, b in zip(tries, tries[1:])],
        "ICMP messages blocked": len(faults),
        "kernel timeouts": counters["sender"].get("TcpExt.TCPTimeouts", 0),
        "kernel loss probes": counters["sender"].get("TcpExt.TCPLossProbes", 0),
    }


if __name__ == "__main__":
    tcplab.main(
        name="pmtud-black-hole",
        summary=f"The router's outgoing MTU is {FAR_MTU} and its ICMP is dropped.",
        conversation=conversation,
        fault=fault,
        check=check,
        far_mtu=FAR_MTU,
    )
