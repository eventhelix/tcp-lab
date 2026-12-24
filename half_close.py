"""Scenario 9: a half-close. One end stops sending and keeps receiving.

The client sends a list of words and then its FIN, which tells the server that
the list is complete. Only then can the server sort it. The sorted list travels
on the half of the connection that is still open.
"""

import socket
import time

import tcplab
from tcplab import require

WORDS = b"window\nsegment\nport\nhandshake\nchecksum\nacknowledgment\n"
PAUSE = 0.1  # seconds the client takes to decide that its list is complete
WORK = 0.1   # seconds the server spends before each half of its answer


def in_order(words):
    return b"".join(sorted(words.splitlines(keepends=True)))


def conversation():
    def ask(client):
        client.sendall(WORDS)
        time.sleep(PAUSE)
        client.shutdown(socket.SHUT_WR)
        require(tcplab.read_to_end(client) == in_order(WORDS), "wrong answer")

    def answer(connection):
        words = in_order(tcplab.read_to_end(connection))
        middle = words.index(b"port")
        for part in (words[:middle], words[middle:]):
            time.sleep(WORK)
            connection.sendall(part)

    tcplab.converse(ask, answer)


def check(sender, receiver, faults, counters, states, _):
    require(not faults, "the wire interfered")
    require(len(sender) == len(receiver), "a packet was lost")
    fins = [f for f in sender if "F" in f["flags"]]
    require([f["from_sender"] for f in fins] == [True, False],
            "not one FIN from each end, client first")
    first, second = fins
    ack = next((f for f in sender if not f["from_sender"] and f["ack"] == first["seq"]
                + first["len"] + 1), None)
    require(ack and not ack["len"] and "F" not in ack["flags"],
            "the server did not acknowledge the FIN on its own")
    after = [f for f in sender if not f["from_sender"] and f["len"]
             and f["frame"] > first["frame"]]
    require(len(after) == 2, f"{len(after)} data segments after the client's FIN, not 2")
    require(not [f for f in sender if f["from_sender"] and f["len"]
                 and f["frame"] > first["frame"]], "the client sent data after its FIN")

    client, server = states.visited("sender"), states.visited("receiver")
    require("FIN-WAIT-2" in client and client[-2] == "TIME-WAIT", f"client states: {client}")
    require("CLOSE-WAIT" in server and "LAST-ACK" in server, f"server states: {server}")
    return {
        "client FIN": f"frame {first['frame']}",
        "its ACK": f"frame {ack['frame']}",
        "data after the client's FIN": [f["frame"] for f in after],
        "server FIN": f"frame {second['frame']}",
        "half-closed (ms)": round(second["ms"] - first["ms"], 1),
        "client states seen": client,
        "server states seen": server,
        "client in TIME-WAIT (s)": round(states.seconds_in("sender", "TIME-WAIT"), 1),
    }


if __name__ == "__main__":
    tcplab.main(
        name="half-close",
        summary="The client sends its FIN and keeps receiving data.",
        conversation=conversation,
        fault=lambda packet: None,
        check=check,
        states=True,
    )
