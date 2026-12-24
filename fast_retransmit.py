"""Scenario 1: one data segment is lost in mid-transfer.

The segments behind the hole each draw a duplicate ACK. The third one makes the
sender resend at once, long before its retransmission timer would fire.

SACK stays on, as on almost every host today. With SACK on, Linux decides with
RACK-TLP (RFC 8985), which also acts on the third duplicate ACK; the check
proves that count, not a timer, set off this resend.
"""

import tcplab
from tcplab import Drop, require

SEGMENTS = 20
LOST = 12


def fault(packet):
    if packet.data_index == LOST:
        return Drop


def check(sender, receiver, faults, counters):
    require(len(faults) == 1, f"expected one drop, got {len(faults)}")
    hole = faults[0]["seq"]

    sent = [f for f in sender if f["from_sender"] and f["len"] and f["seq"] == hole]
    arrived = [f for f in receiver if f["from_sender"] and f["len"] and f["seq"] == hole]
    require(len(sent) == 2, f"segment {hole} left the sender {len(sent)} times, not 2")
    require(len(arrived) == 1, f"segment {hole} arrived {len(arrived)} times, not 1")
    original, resend = sent

    asking = [f for f in sender if not f["from_sender"] and f["ack"] == hole
              and not f["len"]]
    require(asking, "no ACK ever asked for the lost segment")
    before = [f for f in asking[1:] if f["frame"] < resend["frame"]]
    require(len(before) == 3, f"{len(before)} duplicate ACKs before the resend, not 3")
    require(all(f["sack"] for f in before), "a duplicate ACK carries no SACK block")

    # RACK would also resend once a quarter of the smallest RTT had passed.
    syn, syn_ack = sender[0], sender[1]
    rtt = syn_ack["ms"] - syn["ms"]
    waited = resend["ms"] - before[0]["ms"]
    require(waited < rtt / 4, f"{waited:.1f} ms after the first duplicate ACK: a timer may "
                              "have caused the resend")

    tcp = counters["sender"]
    for name, expected in {"TcpExt.TCPSackRecovery": 1, "TcpExt.TCPFastRetrans": 1,
                           "TcpExt.TCPTimeouts": 0, "TcpExt.TCPLossProbes": 0,
                           "Tcp.RetransSegs": 1}.items():
        require(tcp.get(name, 0) == expected, f"{name} is {tcp.get(name, 0)}, not {expected}")

    return {
        "lost segment": f"seq {hole}, sent in frame {original['frame']}, never arrived",
        "duplicate ACKs before the resend": [f["frame"] for f in before],
        "duplicate ACKs in all": len(asking) - 1,
        "resend": f"frame {resend['frame']}",
        "third duplicate ACK to resend (ms)": round(resend["ms"] - before[2]["ms"], 3),
        "first duplicate ACK to resend (ms)": round(waited, 3),
        "original to resend (ms)": round(resend["ms"] - original["ms"], 3),
        "handshake RTT (ms)": round(rtt, 3),
    }


if __name__ == "__main__":
    tcplab.main(
        name="fast-retransmit",
        summary=f"Data segment {LOST} of {SEGMENTS} is dropped once.",
        conversation=lambda: tcplab.upload(tcplab.payload(SEGMENTS)),
        fault=fault,
        check=check,
    )
