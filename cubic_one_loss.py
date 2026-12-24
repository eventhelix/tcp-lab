"""Scenario 15: the path and the loss of scenario 14, with CUBIC.

CUBIC, the Linux default, cuts its window to 70%: from 20 segments to 14. It climbs
back to 20 along a cubic curve, levels off there, and then grows faster and faster.
"""

import reno_one_loss
from tcplab import require


def check(*evidence):
    result = reno_one_loss.check_one_loss(*evidence, before=20, after=14)
    sizes = result["segments in the first ten bursts"]
    require(sizes[:4] == [10, 20, 14, 15], f"the bursts carry {sizes}")
    return result


if __name__ == "__main__":
    reno_one_loss.scenario("cubic-one-loss", "cubic", check)
