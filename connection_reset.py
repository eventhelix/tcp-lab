"""Scenario 12: a reset in mid-connection.

The server sends part of its response and then aborts. Its kernel sends a RST
where a normal close would send a FIN, and the client's next read fails.
"""

import socket
import struct
import time

import tcplab
from tcplab import require

REQUEST = b"Send the report.\n"
PART = b"Report, page 1 of 2.\n"


def conversation():
    seen = {}

    def ask(client):
        client.sendall(REQUEST)
        require(tcplab.read_exactly(client, len(PART)) == PART, "wrong first page")
        started = time.monotonic()
        try:
            client.recv(1)
        except ConnectionResetError as e:
            seen.update(tcplab.told(e, started))
        else:
            raise tcplab.CheckFailed("the client's read did not fail")

    def answer(connection):
        tcplab.read_exactly(connection, len(REQUEST))
        connection.sendall(PART)
        time.sleep(0.1)  # let the client acknowledge page 1 first
        # Linger 0: close with a reset, as an aborting application does.
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

    tcplab.converse(ask, answer)
    return seen


def check(sender, receiver, faults, counters, states, client):
    require(not faults, "the wire interfered")
    require(len(sender) == len(receiver), "a packet was lost")
    require(not [f for f in sender if "F" in f["flags"]], "somebody sent a FIN")
    reset = sender[-1]
    require("R" in reset["flags"] and not reset["from_sender"], "no reset from the server")
    require(client["error"].startswith("ECONNRESET"), f"the client got {client['error']}")
    for end in ("sender", "receiver"):
        visited = states.visited(end)
        require(visited[-2:] == ["ESTAB", states.END], f"{end} states: {visited}")
    return {
        "reset": f"frame {reset['frame']}, seq {reset['seq']}",
        "packets after the reset": 0,
        "client was told": client["error"],
        "client states seen": states.visited("sender"),
        "server states seen": states.visited("receiver"),
    }


if __name__ == "__main__":
    tcplab.main(
        name="connection-reset",
        summary="The server aborts halfway through its response.",
        conversation=conversation,
        fault=lambda packet: None,
        check=check,
        states=True,
    )
