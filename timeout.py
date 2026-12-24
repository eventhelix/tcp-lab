"""Scenario 16: everything in flight is lost, and the sender starts over.

The path goes dead for 0.9 s as the second burst leaves. All 20 segments are lost, and
so is the tail loss probe (RFC 8985). No ACK comes back, so the retransmission timer
(RFC 6298) fires. The window falls to one segment, and slow start begins again.

Same path and algorithm as scenario 14. Only the size of the loss differs.
"""

import time

import tcplab
from tcplab import Drop, bursts, data_frames, handshake_rtt, require, require_counters

SEGMENTS = 30
FIRST_LOST = 11
OUTAGE = 0.9


class DeadPath:
    """Drops everything toward the receiver for a while, from one segment on."""

    until = None

    def __call__(self, packet):
        if self.until is None and packet.data_index == FIRST_LOST:
            self.until = time.monotonic() + OUTAGE
        if self.until and packet.to_receiver and time.monotonic() < self.until:
            return Drop


def check(sender, receiver, faults, counters, info):
    burst = SEGMENTS - FIRST_LOST + 1
    require(len(faults) == burst + 1, f"{len(faults)} drops, not {burst + 1}")
    require(faults[-1]["resend"], "the last drop is not the tail loss probe")
    require_counters(counters["sender"], {
        "TcpExt.TCPTimeouts": 1, "TcpExt.TCPLossProbes": 1, "TcpExt.TCPFastRetrans": 0,
        "Tcp.RetransSegs": burst + 1})

    groups = bursts(sender)
    sizes = [len(b) for b in groups]
    require(sizes[:7] == [10, burst, 1, 1, 2, 4, 8], f"the bursts carry {sizes}")
    probe, resend = groups[2][0], groups[3][0]
    require(resend["seq"] == faults[0]["seq"], "the timeout did not resend the first hole")

    loss = [row for row in info.rows if row["ca_state"] == "Loss"]
    require(loss and loss[0]["cwnd"] == 1, "cwnd did not fall to 1")
    require(loss[0]["ssthresh"] == 10, f"ssthresh became {loss[0]['ssthresh']}, not 10")
    armed = info.rows[info.rows.index(loss[0]) - 1]
    last_ack = [f for f in sender if not f["from_sender"] and f["frame"] < probe["frame"]][-1]
    return {
        "lost": f"{burst} data segments and the tail loss probe",
        "last ACK before the silence": f"frame {last_ack['frame']}",
        "tail loss probe": f"frame {probe['frame']}, "
                           f"{probe['ms'] - groups[1][-1]['ms']:.1f} ms after the last segment",
        "timeout resend": f"frame {resend['frame']}, "
                          f"{resend['ms'] - probe['ms']:.1f} ms after the probe",
        "retransmission timeout before it fired (ms)": armed["rto_us"] / 1000,
        "retransmission timeout after it fired (ms)": loss[0]["rto_us"] / 1000,
        "cwnd before, after (segments)": [armed["cwnd"], loss[0]["cwnd"]],
        "ssthresh after (segments)": loss[0]["ssthresh"],
        "segments in each burst": sizes,
        "last data segment sent (ms)": round(data_frames(sender)[-1]["ms"], 1),
        "handshake RTT (ms)": round(handshake_rtt(sender), 3),
    }


if __name__ == "__main__":
    tcplab.main(
        name="timeout",
        summary=f"The path is dead for {OUTAGE:g} s from data segment {FIRST_LOST} "
                f"of {SEGMENTS} on, with Reno.",
        conversation=lambda info: tcplab.upload(tcplab.payload(SEGMENTS), info),
        fault=DeadPath(),
        check=check,
        delay=tcplab.LONG_PATH_DELAY,
        sysctls={**tcplab.LARGE_BUFFERS, "net.ipv4.tcp_congestion_control": "reno"},
        tcp_info=True,
    )
