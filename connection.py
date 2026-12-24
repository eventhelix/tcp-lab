"""Scenario 8: one complete connection. Nothing goes wrong.

A three-way handshake, a small request, a small response, and a close with a FIN
from each end. The client closes first, so the client waits in TIME-WAIT.
"""

import socket

import tcplab
from tcplab import require

REQUEST, RESPONSE = b"Hello, server.\n", b"Hello, client.\n"


def conversation():
    def ask(client):
        client.sendall(REQUEST)
        require(tcplab.read_exactly(client, len(RESPONSE)) == RESPONSE, "wrong response")
        client.shutdown(socket.SHUT_WR)
        require(tcplab.read_to_end(client) == b"", "unexpected data after the response")

    def answer(connection):
        require(tcplab.read_exactly(connection, len(REQUEST)) == REQUEST, "wrong request")
        connection.sendall(RESPONSE)
        require(tcplab.read_to_end(connection) == b"", "unexpected data after the request")

    tcplab.converse(ask, answer)


def check(sender, receiver, faults, counters, states, _):
    require(not faults, "the wire interfered")
    require(len(sender) == len(receiver), "a packet was lost")
    require(["".join(filter(str.isalpha, f["flags"])) for f in sender[:3]] == ["S", "AS", "A"],
            "the capture does not open with SYN, SYN-ACK, ACK")
    fins = [f for f in sender if "F" in f["flags"]]
    require([f["from_sender"] for f in fins] == [True, False],
            "not one FIN from each end, client first")
    require(sender[-1]["from_sender"] and sender[-1]["ack"] == fins[1]["seq"] + 1,
            "the last packet does not acknowledge the server's FIN")
    require(not [f for f in sender if "R" in f["flags"]], "a reset")

    client, server = states.visited("sender"), states.visited("receiver")
    require(client[-2:] == ["TIME-WAIT", states.END], f"client states: {client}")
    require("TIME-WAIT" not in server, f"server states: {server}")
    return {
        "handshake": [f["frame"] for f in sender[:3]],
        "FINs": [f["frame"] for f in fins],
        "packets from the first FIN to the end": len(sender) - fins[0]["frame"] + 1,
        "handshake RTT (ms)": round(tcplab.handshake_rtt(sender), 3),
        "client states seen": client,
        "server states seen": server,
        "client in TIME-WAIT (s)": round(states.seconds_in("sender", "TIME-WAIT"), 1),
    }


if __name__ == "__main__":
    tcplab.main(
        name="connection",
        summary="One complete connection: handshake, request, response, close.",
        conversation=conversation,
        fault=lambda packet: None,
        check=check,
        states=True,
    )
