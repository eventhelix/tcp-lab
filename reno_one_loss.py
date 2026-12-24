"""Scenario 14: Reno loses one segment, and halves its window.

The first segment of the second burst is dropped, while 20 segments are in flight.
Three duplicate ACKs start fast recovery. The window falls from 20 to 10 segments,
and then grows by one segment per round trip: congestion avoidance.
"""

import tcplab
from tcplab import Drop, bursts, data_frames, handshake_rtt, require, require_counters

SEGMENTS = 1400
LOST = 11


def fault(packet):
    if packet.data_index == LOST:
        return Drop


def check_one_loss(sender, receiver, faults, counters, info, *, before, after):
    """What Reno and CUBIC have in common. `before` and `after` are cwnd in segments."""
    require(len(faults) == 1, f"expected one drop, got {len(faults)}")
    hole = faults[0]["seq"]
    sent, arrived = data_frames(sender, hole), data_frames(receiver, hole)
    require(len(sent) == 2, f"segment {hole} left the sender {len(sent)} times, not 2")
    require(len(arrived) == 1, f"segment {hole} arrived {len(arrived)} times, not 1")
    require_counters(counters["sender"], {
        "Tcp.RetransSegs": 1, "TcpExt.TCPSackRecovery": 1, "TcpExt.TCPTimeouts": 0,
        "TcpExt.TCPLossProbes": 0})

    recovery = [row for row in info.rows if row["ca_state"] == "Recovery"]
    require(recovery, "TCP_INFO never showed fast recovery")
    first = info.rows.index(recovery[0])
    exit_row = info.rows[info.rows.index(recovery[-1]) + 1]
    require(info.rows[first - 1]["cwnd"] == before,
            f"cwnd was {info.rows[first - 1]['cwnd']} before the loss, not {before}")
    require(recovery[0]["ssthresh"] == after,
            f"ssthresh became {recovery[0]['ssthresh']}, not {after}")
    require(exit_row["cwnd"] in (after, after + 1),
            f"cwnd was {exit_row['cwnd']} after recovery, not {after}")
    require(all(row["ca_state"] != "Loss" for row in info.rows), "a timeout")

    zero = sender[0]["epoch"]
    regained = next(row for row in info.rows
                    if row["epoch"] > exit_row["epoch"] and row["cwnd"] >= before)
    return {
        "lost segment": f"seq {hole}, sent in frame {sent[0]['frame']}, never arrived",
        "resend": f"frame {sent[1]['frame']}",
        "cwnd before the loss (segments)": before,
        "ssthresh after the loss (segments)": after,
        "cwnd values during recovery": sorted({r["cwnd"] for r in recovery}, reverse=True),
        "recovery from, to (ms)": [round((row["epoch"] - zero) * 1000, 1)
                                   for row in (recovery[0], exit_row)],
        f"cwnd back at {before} (ms)": round((regained["epoch"] - zero) * 1000, 1),
        "segments in the first ten bursts": [len(b) for b in bursts(sender)][:10],
        "largest cwnd (segments)": max(row["cwnd"] for row in info.rows),
        "last data segment sent (ms)": round(data_frames(sender)[-1]["ms"], 1),
        "handshake RTT (ms)": round(handshake_rtt(sender), 3),
    }


def check(*evidence):
    result = check_one_loss(*evidence, before=20, after=10)
    sizes = result["segments in the first ten bursts"]
    require(sizes == [10, 20, 10, 10, 11, 12, 13, 14, 15, 16], f"the bursts carry {sizes}")
    return result


def scenario(name, algorithm, check):
    tcplab.main(
        name=name,
        summary=f"Data segment {LOST} of {SEGMENTS} is dropped once, with {algorithm}.",
        conversation=lambda info: tcplab.upload(tcplab.payload(SEGMENTS), info),
        fault=fault,
        check=check,
        delay=tcplab.LONG_PATH_DELAY,
        sysctls={**tcplab.LARGE_BUFFERS, "net.ipv4.tcp_congestion_control": algorithm},
        tcp_info=True,
    )


if __name__ == "__main__":
    scenario("reno-one-loss", "reno", check)
