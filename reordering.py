"""Scenario 3: one data segment is overtaken by its successors. Nothing is lost.

From the sender it looks like scenario 1: three duplicate ACKs, so it resends.
The late original then arrives, and so does the needless copy. The receiver
reports the copy with a D-SACK (RFC 2883), which proves nothing was lost.
"""

import tcplab
from tcplab import acks, data_frames, handshake_rtt, require

SEGMENTS = 20
LATE = 12
EXTRA = 0.008  # seconds; full segments leave the wire about 1.2 ms apart


def fault(packet):
    if packet.data_index == LATE and packet.to_receiver and not packet.resend:
        return EXTRA


def check(sender, receiver, faults, counters):
    require(len(faults) == 1 and faults[0]["action"] == "delay", "expected one delay")
    late = faults[0]["seq"]
    sent, arrived = data_frames(sender, late), data_frames(receiver, late)
    require(len(sent) == 2, f"segment {late} left the sender {len(sent)} times, not 2")
    require(len(arrived) == 2, f"segment {late} arrived {len(arrived)} times, not 2")
    require(len(data_frames(sender)) == len(data_frames(receiver)), "a segment was lost")

    before = [f for f in acks(sender, late)[1:] if f["frame"] < sent[1]["frame"]]
    require(len(before) == 3, f"{len(before)} duplicate ACKs before the resend, not 3")
    overtook = [f for f in data_frames(receiver)
                if f["seq"] > late and f["frame"] < arrived[0]["frame"]]
    dsack = [f for f in acks(sender) if f["sack"] and f["sack"][0][1] <= f["ack"]]
    require(len(dsack) == 1, f"{len(dsack)} D-SACKs, not 1")
    require(dsack[0]["sack"][0][0] == late, "the D-SACK names another segment")
    return {
        "late segment": f"seq {late}, sent in sender frame {sent[0]['frame']}",
        "arrived late in receiver frame": arrived[0]["frame"],
        "segments that overtook it": len(overtook),
        "duplicate ACKs before the resend": [f["frame"] for f in before],
        "needless resend": f"sender frame {sent[1]['frame']}, "
                           f"receiver frame {arrived[1]['frame']}",
        "D-SACK": f"sender frame {dsack[0]['frame']}, block {dsack[0]['sack'][0]}",
        "handshake RTT (ms)": round(handshake_rtt(sender), 3),
    }


if __name__ == "__main__":
    tcplab.main(
        name="reordering",
        summary=f"Data segment {LATE} of {SEGMENTS} is held {EXTRA * 1000:g} ms longer "
                "than its neighbors. Nothing is dropped.",
        conversation=lambda: tcplab.upload(tcplab.payload(SEGMENTS)),
        fault=fault,
        check=check,
    )
