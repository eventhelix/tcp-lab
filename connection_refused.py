"""Scenario 10: connection refused. No program listens on the port.

The host is up and the SYN reaches it, so its TCP answers at once with a reset.
"""

import tcplab
from tcplab import require


def check(sender, receiver, faults, counters, states, client):
    require(not faults, "the wire interfered")
    require(len(sender) == len(receiver) == 2, f"{len(sender)} packets, not 2")
    syn, reset = sender
    require(syn["from_sender"] and "S" in syn["flags"], "the first packet is not a SYN")
    require("R" in reset["flags"] and "A" in reset["flags"], "the answer is not RST, ACK")
    require(client["error"].startswith("ECONNREFUSED"), f"the client got {client['error']}")
    require(states.visited("receiver") == [states.END], "the server host opened a socket")
    return {
        "SYN to reset (ms)": round(reset["ms"], 3),
        "reset acknowledges": reset["ack"],
        "reset window": reset["window"],
        "client was told": client["error"],
        "client waited (ms)": client["after_ms"],
        "client states seen": states.visited("sender"),
    }


if __name__ == "__main__":
    tcplab.main(
        name="connection-refused",
        summary="A SYN to a port on which no program listens.",
        conversation=lambda: tcplab.attempt(listening=False),
        fault=lambda packet: None,
        check=check,
        states=True,
    )
