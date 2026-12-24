"""Scenario 4: the receiving application stops reading. The network is fine.

Its socket buffer fills, so the receiver advertises a window of zero. The
sender must stop, and probes the window until the application reads again.
"""

import socket
import time

import tcplab
from tcplab import acks, data_frames, require, require_counters

SEGMENTS = 30
READ_FIRST = 4 * tcplab.MSS
PAUSE = 4.0
BUFFER = 16384  # requested; Linux doubles it to cover its own bookkeeping


def conversation():
    data = tcplab.payload(SEGMENTS)

    def send(client):
        client.sendall(data)
        client.shutdown(socket.SHUT_WR)
        tcplab.read_to_end(client)

    def receive(connection):
        first = tcplab.read_exactly(connection, READ_FIRST)
        time.sleep(PAUSE)
        require(first + tcplab.read_to_end(connection) == data,
                "the data did not arrive intact")

    tcplab.converse(send, receive, rcvbuf=BUFFER)


def check(sender, receiver, faults, counters):
    require(not faults, "the wire interfered")
    closed = [f for f in acks(sender) if f["window"] == 0]
    require(closed, "the window never closed")
    opened = next((f for f in acks(sender)
                   if f["window"] and f["frame"] > closed[0]["frame"]), None)
    require(opened, "the window never opened again")
    probes = [f for f in sender if f["from_sender"]
              and closed[0]["frame"] < f["frame"] < opened["frame"]]
    require(len(probes) >= 3, f"only {len(probes)} window probes")
    require(len(closed) == len(probes) + 1, "a probe went unanswered")
    require(len(data_frames(sender)) == len(data_frames(receiver)), "a segment was lost")
    require_counters(counters["sender"], {"Tcp.RetransSegs": 0})
    times = [closed[0]["ms"]] + [f["ms"] for f in probes]
    return {
        "zero window": f"frame {closed[0]['frame']}",
        "probes": [f["frame"] for f in probes],
        "probe bytes": sorted({f["len"] for f in probes}),
        "probe seq": sorted({f["seq"] for f in probes}),
        "next new seq": closed[0]["ack"],
        "gaps before each probe (ms)": [round(b - a, 1) for a, b in zip(times, times[1:])],
        "window opens": f"frame {opened['frame']}, {opened['window']} bytes",
        "stalled (ms)": round(opened["ms"] - closed[0]["ms"], 1),
    }


if __name__ == "__main__":
    tcplab.main(
        name="zero-window",
        summary=f"The receiving application stops reading for {PAUSE:g} seconds. "
                "Nothing is dropped or delayed.",
        conversation=conversation,
        fault=lambda packet: None,
        check=check,
    )
