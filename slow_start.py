"""Scenario 13: slow start on a clean path. Nothing is lost.

The sender begins with 10 segments and doubles its window every round trip, so the
first five bursts carry 10, 20, 40, 80, and 160 segments. The path holds about 165
segments. A larger window only builds a queue on the way, which shows as a longer
round trip. CUBIC's HyStart notices, and ends slow start before any loss.
"""

import tcplab
from tcplab import InfoLog, bursts, handshake_rtt, require, require_counters

SEGMENTS = 1000


def check(sender, receiver, faults, counters, info):
    require(not faults, "the wire interfered")
    require(len(sender) == len(receiver), "a packet was lost")
    sizes = [len(b) for b in bursts(sender)]
    require(sizes[:5] == [10, 20, 40, 80, 160], f"the bursts carry {sizes[:5]} segments")

    require_counters(counters["sender"], {"Tcp.RetransSegs": 0, "TcpExt.TCPTimeouts": 0})
    hystart = {k.split(".")[1]: v for k, v in counters["sender"].items() if "Hystart" in k}
    require(hystart, "HyStart never ended slow start")
    left = next((row for row in info.rows if row["ssthresh"] < InfoLog.INFINITE), None)
    require(left, "TCP_INFO never showed a slow start threshold")
    require(all(row["ca_state"] == "Open" for row in info.rows), "the sender saw trouble")

    zero = sender[0]["epoch"]
    return {
        "segments in the first five bursts": sizes[:5],
        "slow start ended by HyStart (ms)": round((left["epoch"] - zero) * 1000, 1),
        "ssthresh set by HyStart (segments)": left["ssthresh"],
        "HyStart counters": hystart,
        "largest cwnd (segments)": max(row["cwnd"] for row in info.rows),
        "handshake RTT (ms)": round(handshake_rtt(sender), 3),
        "largest smoothed RTT (ms)": max(row["srtt_us"] for row in info.rows) / 1000,
    }


if __name__ == "__main__":
    tcplab.main(
        name="slow-start",
        summary=f"{SEGMENTS} data segments on a clean path, with CUBIC.",
        conversation=lambda info: tcplab.upload(tcplab.payload(SEGMENTS), info),
        fault=lambda packet: None,
        check=check,
        delay=tcplab.LONG_PATH_DELAY,
        sysctls=tcplab.LARGE_BUFFERS,
        tcp_info=True,
    )
