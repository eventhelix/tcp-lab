"""Scenario 2: the last data segment is lost.

No later data follows it, so no duplicate ACK can report the hole. The sender
hears nothing and has to act on a timer: a tail loss probe (RFC 8985) or, if
that is off or also lost, the retransmission timeout (RFC 6298).
"""

import tcplab
from tcplab import Drop, acks, data_frames, handshake_rtt, require, require_counters

SEGMENTS = 10


def fault(packet):
    if packet.data_index == SEGMENTS and packet.to_receiver:
        return Drop


def check(sender, receiver, faults, counters):
    require(len(faults) == 1, f"expected one drop, got {len(faults)}")
    hole = faults[0]["seq"]
    sent, arrived = data_frames(sender, hole), data_frames(receiver, hole)
    require(len(sent) == 2, f"the last segment left the sender {len(sent)} times, not 2")
    require(len(arrived) == 1, f"the last segment arrived {len(arrived)} times, not 1")
    original, probe = sent

    asking = [f for f in acks(sender, hole) if f["frame"] < probe["frame"]]
    require(len(asking) == 1, f"{len(asking) - 1} duplicate ACKs came before the resend")
    require_counters(counters["sender"], {
        "TcpExt.TCPLossProbes": 1, "TcpExt.TCPTimeouts": 0, "TcpExt.TCPFastRetrans": 0})
    return {
        "lost segment": f"seq {hole}, sent in frame {original['frame']}, never arrived",
        "last ACK before the silence": f"frame {asking[0]['frame']}",
        "duplicate ACKs before the resend": 0,
        "tail loss probe": f"frame {probe['frame']}",
        "silence before the probe (ms)": round(probe["ms"] - asking[0]["ms"], 3),
        "original to resend (ms)": round(probe["ms"] - original["ms"], 3),
        "handshake RTT (ms)": round(handshake_rtt(sender), 3),
    }


if __name__ == "__main__":
    tcplab.main(
        name="tail-loss",
        summary=f"The last of {SEGMENTS} data segments is dropped once.",
        conversation=lambda: tcplab.upload_with_reply(tcplab.payload(SEGMENTS)),
        fault=fault,
        check=check,
    )
