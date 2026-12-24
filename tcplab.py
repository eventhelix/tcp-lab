"""A small TCP lab: real Linux TCP connections over a path that Python controls.

    sender ---- wire (Python) ---- router ---- receiver
    192.0.2.10             192.0.2.1 | 198.51.100.1      198.51.100.20

Each box is a Linux network namespace. The sender, router, and receiver run the
kernel's own TCP/IP. The wire is a user-space bridge: it reads every Ethernet
frame between the sender and the router, holds it for the path's delay and
rate, and asks the scenario's fault function whether to drop it or hold it
longer. It never changes or creates a packet.

Both ends are captured with tcpdump. They share one kernel clock, so times in
the two files can be compared directly.

Needs Linux, Python 3.12+, iproute2, ethtool, tcpdump, and tshark (with
editcap). Runs without root: each script restarts itself in a user namespace.
"""

import contextlib
import errno
import heapq
import json
import os
import platform
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

LAB = Path(__file__).resolve().parent

SENDER, ROUTER_NEAR = "192.0.2.10", "192.0.2.1"
ROUTER_FAR, RECEIVER = "198.51.100.1", "198.51.100.20"
SENDER_PORT, RECEIVER_PORT = 50000, 9000

# TCP payload per full segment: 1500 MTU - 20 IP - 20 TCP - 12 timestamps.
MSS = 1448

# Every setting the scenarios depend on, written out rather than inherited from
# the host. These are the Linux defaults. A scenario overrides what it needs.
SYSCTLS = {
    "net.ipv4.tcp_congestion_control": "cubic",
    "net.ipv4.tcp_sack": "1",
    "net.ipv4.tcp_dsack": "1",
    "net.ipv4.tcp_recovery": "1",
    "net.ipv4.tcp_early_retrans": "3",
    "net.ipv4.tcp_reordering": "3",
    "net.ipv4.tcp_timestamps": "1",
    "net.ipv4.tcp_window_scaling": "1",
    "net.ipv4.tcp_mtu_probing": "0",
    "net.ipv4.ip_no_pmtu_disc": "0",
}


# The congestion control scenarios use a long path: 100 ms each way. The buffers are
# larger than the Linux defaults, so that only the congestion window limits the sender.
LONG_PATH_DELAY = 0.100
LARGE_BUFFERS = {
    "net.ipv4.tcp_rmem": "4096 1048576 6291456",
    "net.ipv4.tcp_wmem": "4096 1048576 6291456",
}


class CheckFailed(Exception):
    """The capture does not show what the scenario promises."""


def run(*cmd):
    subprocess.run(cmd, check=True)


# --- Namespaces -------------------------------------------------------------


def enter_sandbox():
    """Restart this script as root of its own user, network, and mount namespace."""
    if os.environ.get("TCPLAB_INSIDE"):
        run("mount", "-t", "tmpfs", "tmpfs", "/run")
        return
    os.environ["TCPLAB_INSIDE"] = "1"
    os.execvp(
        "unshare",
        ["unshare", "--user", "--map-root-user", "--net", "--mount", "--",
         sys.executable, *sys.argv],
    )


@contextlib.contextmanager
def inside(ns):
    """Run the block in a namespace. Sockets opened there stay there."""
    home = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    there = os.open(f"/run/netns/{ns}", os.O_RDONLY)
    try:
        os.setns(there, os.CLONE_NEWNET)
        yield
    finally:
        os.setns(home, os.CLONE_NEWNET)
        os.close(there)
        os.close(home)


def link(ns_a, if_a, ns_b, if_b):
    """Join two namespaces with a virtual cable, offloads off.

    Offloads must be off, or the capture shows oversized segments and wrong
    checksums that never cross a real wire.
    """
    run("ip", "link", "add", if_a, "netns", ns_a, "type", "veth",
        "peer", "name", if_b, "netns", ns_b)
    for ns, dev in ((ns_a, if_a), (ns_b, if_b)):
        with inside(ns):
            subprocess.run(
                ["ethtool", "-K", dev, "tso", "off", "gso", "off", "gro", "off",
                 "tx", "off", "rx", "off"], check=True, stdout=subprocess.DEVNULL)
            run("ip", "link", "set", dev, "up")


def mac(ns, dev):
    with inside(ns):
        out = subprocess.check_output(["ip", "-j", "link", "show", dev])
    return json.loads(out)[0]["address"]


def build_network(sysctls, far_mtu):
    for ns in ("sender", "wire", "router", "receiver"):
        run("ip", "netns", "add", ns)
        with inside(ns):
            Path("/proc/sys/net/ipv6/conf/all/disable_ipv6").write_text("1")
            Path("/proc/sys/net/ipv6/conf/default/disable_ipv6").write_text("1")
            run("ip", "link", "set", "lo", "up")
    link("sender", "eth0", "wire", "near")
    link("wire", "far", "router", "eth0")
    link("router", "eth1", "receiver", "eth0")

    for ns, dev, address in (
        ("sender", "eth0", SENDER), ("router", "eth0", ROUTER_NEAR),
        ("router", "eth1", ROUTER_FAR), ("receiver", "eth0", RECEIVER),
    ):
        with inside(ns):
            run("ip", "addr", "add", f"{address}/24", "dev", dev)

    # Fixed neighbor entries keep ARP out of the captures and the timings.
    for ns, dev, address, peer_ns, peer_dev in (
        ("sender", "eth0", ROUTER_NEAR, "router", "eth0"),
        ("router", "eth0", SENDER, "sender", "eth0"),
        ("router", "eth1", RECEIVER, "receiver", "eth0"),
        ("receiver", "eth0", ROUTER_FAR, "router", "eth1"),
    ):
        peer_mac = mac(peer_ns, peer_dev)
        with inside(ns):
            run("ip", "neigh", "replace", address, "lladdr", peer_mac, "dev", dev,
                "nud", "permanent")

    with inside("sender"):
        run("ip", "route", "add", "default", "via", ROUTER_NEAR)
    with inside("receiver"):
        run("ip", "route", "add", "default", "via", ROUTER_FAR)
    with inside("router"):
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
        run("ip", "link", "set", "eth1", "mtu", str(far_mtu))

    applied = {}
    for ns in ("sender", "receiver"):
        with inside(ns):
            for name, value in sysctls.items():
                path = Path("/proc/sys") / name.replace(".", "/")
                path.write_text(value)
                applied[name] = path.read_text().strip()
    return applied


# --- The wire ---------------------------------------------------------------


@dataclass
class Packet:
    """What a fault function sees of one frame crossing the wire."""

    to_receiver: bool
    protocol: int       # 6 TCP, 1 ICMP
    length: int         # IP total length
    seq: int = 0        # relative to the first data byte = 1, as in Wireshark
    ack: int = 0
    flags: int = 0
    payload: int = 0
    data_index: int = 0  # nth new data segment, from 1; 0 if none or a resend
    resend: bool = False


class Drop:
    """Returned by a fault function: the wire discards the frame."""


class Wire(threading.Thread):
    """Forwards frames between the sender and the router, with delay and rate.

    A fault function gets each Packet and returns None (forward), Drop, or a
    number of extra seconds to hold the frame.
    """

    def __init__(self, delay, rate, fault):
        super().__init__(daemon=True)
        self.delay, self.rate, self.fault = delay, rate, fault
        self.faults = []          # what the wire did, with times
        self.error = None
        self._halt = threading.Event()
        self._isn = {}            # direction -> initial sequence number
        self._highest = {}        # direction -> highest sequence number sent
        self._count = 0
        with inside("wire"):
            self.near, self.far = self._port("near"), self._port("far")

    @staticmethod
    def _port(dev):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        s.setsockopt(263, 23, 1)  # SOL_PACKET, PACKET_IGNORE_OUTGOING
        s.bind((dev, 0))
        s.setblocking(False)
        return s

    def stop(self):
        self._halt.set()
        self.join()
        if self.error:
            raise self.error

    def run(self):
        try:
            self._forward()
        except Exception as e:  # reported by stop(), in the main thread
            self.error = e

    def _forward(self):
        queue, order = [], 0
        busy_until = {self.near: 0.0, self.far: 0.0}
        other = {self.near: self.far, self.far: self.near}
        while not self._halt.is_set():
            wait = 0.05
            if queue:
                wait = min(wait, max(0.0, queue[0][0] - time.monotonic()))
            readable, _, _ = select.select([self.near, self.far], [], [], wait)
            for port in readable:
                with contextlib.suppress(BlockingIOError):
                    while True:
                        frame = port.recv(65535)
                        now = time.monotonic()
                        extra = self._judge(frame, port is self.near)
                        if extra is Drop:
                            continue
                        start = max(now, busy_until[port])
                        busy_until[port] = start + len(frame) * 8 / self.rate
                        order += 1
                        heapq.heappush(queue, (
                            busy_until[port] + self.delay + extra, order,
                            other[port], frame))
            while queue and queue[0][0] <= time.monotonic():
                _, _, port, frame = heapq.heappop(queue)
                port.send(frame)

    def _judge(self, frame, to_receiver):
        if frame[12:14] != b"\x08\x00":
            return 0.0
        packet = self._parse(frame[14:], to_receiver)
        verdict = self.fault(packet)
        if verdict is None:
            return 0.0
        self.faults.append({
            "epoch": time.time(),
            "action": "drop" if verdict is Drop else "delay",
            "extra_seconds": None if verdict is Drop else verdict,
            "to_receiver": to_receiver, "protocol": packet.protocol,
            "seq": packet.seq, "payload": packet.payload, "length": packet.length,
            "data_index": packet.data_index, "resend": packet.resend,
        })
        return verdict

    def _parse(self, ip, to_receiver):
        header = (ip[0] & 0x0F) * 4
        length = struct.unpack("!H", ip[2:4])[0]
        packet = Packet(to_receiver, ip[9], length)
        if packet.protocol != 6:
            return packet
        tcp = ip[header:length]
        seq, ack, offset, packet.flags = struct.unpack("!IIBB", tcp[4:14])
        packet.payload = len(tcp) - (offset >> 4) * 4
        if packet.flags & 0x02:
            self._isn[to_receiver] = seq
        packet.seq = (seq - self._isn.get(to_receiver, seq)) % 2**32
        packet.ack = (ack - self._isn.get(not to_receiver, ack)) % 2**32
        if packet.payload:
            end = packet.seq + packet.payload
            if end <= self._highest.get(to_receiver, 0):
                packet.resend = True
            else:
                self._highest[to_receiver] = end
                if to_receiver:
                    self._count += 1
                    packet.data_index = self._count
        return packet


# --- Capture ----------------------------------------------------------------


@contextlib.contextmanager
def capture(ns, path):
    with inside(ns):
        # -Z root: "root" here is only this user namespace's root.
        process = subprocess.Popen(
            ["tcpdump", "-i", "eth0", "-s", "0", "-U", "--immediate-mode",
             "-Z", "root", "-w", str(path), "ip"],
            stderr=subprocess.PIPE, text=True)
    for line in process.stderr:
        if "listening on" in line:
            break
    else:
        raise RuntimeError(f"tcpdump did not start in {ns}")
    try:
        yield
    finally:
        time.sleep(0.3)
        process.send_signal(signal.SIGINT)
        summary = process.stderr.read()
        process.wait()
    if "0 packets dropped by kernel" not in summary:
        raise RuntimeError(f"tcpdump lost packets in {ns}: {summary}")


FIELDS = [
    "frame.number", "frame.time_epoch", "ip.src", "ip.ttl", "tcp.seq", "tcp.len",
    "tcp.ack", "tcp.flags.str", "tcp.window_size", "tcp.options.sack_le",
    "tcp.options.sack_re", "icmp.type", "icmp.code", "icmp.mtu", "ip.len",
    "_ws.col.info",
]


def read_capture(path):
    """Decode a capture with tshark into one dict per frame."""
    command = ["tshark", "-r", str(path), "-T", "fields", "-E", "separator=/t",
               "-E", "occurrence=a"]
    for field in FIELDS:
        command += ["-e", field]
    out = subprocess.check_output(command, text=True, stderr=subprocess.DEVNULL)
    frames = []
    for row in out.splitlines():
        v = dict(zip(FIELDS, row.split("\t")))
        tcp = v["tcp.seq"] != ""
        frames.append({
            "frame": int(v["frame.number"]),
            "epoch": float(v["frame.time_epoch"]),
            "from_sender": v["ip.src"].split(",")[0] == SENDER,
            "src": v["ip.src"].split(",")[0],
            "ttl": int(v["ip.ttl"].split(",")[0]),
            "ip_len": int(v["ip.len"].split(",")[0]),
            "tcp": tcp and v["icmp.type"] == "",
            "seq": int(v["tcp.seq"].split(",")[0]) if tcp else None,
            "len": int(v["tcp.len"].split(",")[0]) if v["tcp.len"] else 0,
            "ack": int(v["tcp.ack"].split(",")[0]) if v["tcp.ack"] else None,
            "flags": v["tcp.flags.str"].replace("·", ""),
            "window": int(v["tcp.window_size"].split(",")[0]) if v["tcp.window_size"] else None,
            "sack": list(zip(
                [int(x) for x in v["tcp.options.sack_le"].split(",") if x],
                [int(x) for x in v["tcp.options.sack_re"].split(",") if x])),
            "icmp": (int(v["icmp.type"]), int(v["icmp.code"])) if v["icmp.type"] else None,
            "icmp_mtu": int(v["icmp.mtu"]) if v["icmp.mtu"] else None,
            "info": v["_ws.col.info"],
        })
    for f in frames:
        f["ms"] = (f["epoch"] - frames[0]["epoch"]) * 1000
    return frames


# --- The clock --------------------------------------------------------------


class ClockWatch(threading.Thread):
    """Compares the clock that stamps the packets with the raw hardware counter.

    Time synchronization can run the clock fast or slow, or make it jump, and the
    capture then shows intervals that never happened.
    """

    MAX_STEP, MAX_RATE = 0.002, 0.002  # 2 ms at once; 2 ms per second

    def __init__(self):
        super().__init__(daemon=True)
        self.largest_step = 0.0
        self._halt = threading.Event()
        self._start = time.monotonic_ns(), self._offset()

    @staticmethod
    def _offset():
        return time.time() - time.clock_gettime(time.CLOCK_MONOTONIC_RAW)

    def run(self):
        last = self._offset()
        while not self._halt.wait(0.005):
            now = self._offset()
            self.largest_step = max(self.largest_step, abs(now - last))
            last = now

    def stop(self):
        self._halt.set()
        self.join()
        seconds = (time.monotonic_ns() - self._start[0]) / 1e9
        self.rate_error = (self._offset() - self._start[1]) / seconds

    def verify(self):
        require(self.largest_step < self.MAX_STEP and abs(self.rate_error) < self.MAX_RATE,
                f"the system clock is not steady: {self.rate_error:+.2%} fast on average, "
                f"largest jump {self.largest_step * 1000:.1f} ms. See README, \"The clock\"")


# --- Kernel counters --------------------------------------------------------


def counters(ns):
    """The namespace's own TCP counters: they name the rule that fired."""
    totals = {}
    with inside(ns):
        for name in ("snmp", "netstat"):
            lines = Path(f"/proc/thread-self/net/{name}").read_text().splitlines()
            for keys, values in zip(lines[::2], lines[1::2]):
                group = keys.split(":")[0]
                if group in ("Tcp", "TcpExt", "Icmp"):
                    for k, v in zip(keys.split()[1:], values.split()[1:]):
                        totals[f"{group}.{k}"] = int(v)
    return totals


def changed(before, after):
    return {k: v - before.get(k, 0) for k, v in after.items() if v != before.get(k, 0)}


# --- Connection states -------------------------------------------------------


class StateLog(threading.Thread):
    """Runs `ss` in both hosts over and over, and keeps a row when a state changes.

    A state is in the host, not in any packet, so a capture can only suggest it.
    A state shorter than the few milliseconds between two samples is missed.
    """

    END = "(no socket)"

    def __init__(self):
        super().__init__(daemon=True)
        self.rows = []            # epoch, end, state, the line that ss printed
        self.gone = {"sender": False, "receiver": False}
        self._halt = threading.Event()

    def run(self):
        last = {}
        while not self._halt.is_set():
            for end in ("sender", "receiver"):
                with inside(end):
                    out = subprocess.check_output(["ss", "-tanoH"], text=True)
                now = time.time()
                lines = [line.rstrip() for line in out.splitlines()] or [self.END]
                # Compare state and addresses, not the queues and timers.
                seen = [(v[0], v[3], v[4]) if len(v := line.split()) > 4 else line
                        for line in lines]
                self.gone[end] = all(line == self.END or line.startswith("LISTEN")
                                     for line in lines)
                if seen != last.get(end):
                    last[end] = seen
                    self.rows += [(now, end, line if line == self.END else line.split()[0],
                                   line) for line in lines]
            time.sleep(0.001)

    def finish(self, patience=90):
        """Wait for both ends to forget the connection, TIME-WAIT included."""
        deadline = time.monotonic() + patience
        while not all(self.gone.values()):
            require(time.monotonic() < deadline, "a socket outlived the scenario")
            time.sleep(0.01)
        self._halt.set()
        self.join()

    def visited(self, end):
        """The states one end passed through, in order, without the listener's."""
        states = [row[2] for row in self.rows if row[1] == end and row[2] != "LISTEN"]
        return [s for i, s in enumerate(states) if i == 0 or s != states[i - 1]]

    def seconds_in(self, end, state):
        """From the first sample that shows a state to the first that doesn't."""
        rows = [row for row in self.rows if row[1] == end]
        first = next(row[0] for row in rows if row[2] == state)
        return next(row[0] for row in rows if row[0] > first and row[2] != state) - first

    def text(self, zero):
        head = ("# `ss -tanoH`, run in both hosts every few milliseconds. A row is kept when\n"
                "# a state changes. Times are milliseconds from the capture's first packet.\n"
                "# Columns: time, host, then the line as ss printed it: state, receive queue,\n"
                "# send queue, local address, peer address, timer.\n")
        return head + "".join(f"{(at - zero) * 1000:>10.1f}  {end:<8}  {line}\n"
                              for at, end, _, line in self.rows)


# --- The sender's TCP_INFO ----------------------------------------------------


class InfoLog(threading.Thread):
    """Reads the sending socket's TCP_INFO about once a millisecond.

    The congestion window (cwnd) and the slow start threshold (ssthresh) are the
    sender's own variables. No packet carries them, so a capture can't show them.
    A row is kept when a value changes. A value that lasts less than the time
    between two samples is missed.
    """

    CA_STATES = ("Open", "Disorder", "CWR", "Recovery", "Loss")
    # name -> index among the 32-bit fields that follow the first 8 bytes of
    # struct tcp_info (linux/tcp.h). The kernel counts these windows in segments.
    FIELDS = {"cwnd": 18, "ssthresh": 17, "unacked": 4, "sacked": 5, "lost": 6,
              "retrans": 7, "srtt_us": 15, "rttvar_us": 16, "rto_us": 0}
    INFINITE = 0x7FFFFFFF         # ssthresh before anything has set it

    def __init__(self):
        super().__init__(daemon=True)
        self.rows = []            # dicts: epoch, ca_state, and FIELDS
        self.samples = 0
        self._halt = threading.Event()

    def watch(self, connection):
        self.connection = connection
        self.start()

    def run(self):
        last = None
        while not self._halt.is_set():
            raw = self.connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
            now = time.time()
            self.samples += 1
            words = struct.unpack("=24I", raw[8:104])
            seen = {"ca_state": self.CA_STATES[raw[1]],
                    **{name: words[i] for name, i in self.FIELDS.items()}}
            if seen != last:
                last = seen
                self.rows.append({"epoch": now, **seen})
            time.sleep(0.001)

    def finish(self):
        """Call this before the socket closes."""
        self._halt.set()
        self.join()

    def text(self, zero):
        names = ["ca_state", *self.FIELDS]
        lines = ["ms," + ",".join(names)]
        for row in self.rows:
            values = ["" if n == "ssthresh" and row[n] >= self.INFINITE else str(row[n])
                      for n in names]
            lines.append(f"{(row['epoch'] - zero) * 1000:.3f}," + ",".join(values))
        return "\n".join(lines) + "\n"


def cubic_parameters():
    """CUBIC's settings are the kernel's, not the namespace's, so only record them."""
    folder = Path("/sys/module/tcp_cubic/parameters")
    return {f.name: f.read_text().strip() for f in sorted(folder.glob("*"))}


# --- Running a scenario -----------------------------------------------------


def payload(segments):
    """Readable filler: each full segment starts with its own number."""
    return b"".join(
        (f"segment {n:03d} " * 200).encode()[:MSS] for n in range(1, segments + 1))


def converse(client_side, server_side, *, rcvbuf=None):
    """Open one connection and run each end's application on it.

    The server side runs in its own thread, so neither end waits for the other
    except through TCP itself.
    """
    with inside("receiver"):
        listener = socket.socket()
    if rcvbuf:  # before listen(), so the handshake offers a matching window
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    listener.bind((RECEIVER, RECEIVER_PORT))
    listener.listen()
    with inside("sender"):
        client = socket.socket()
    client.bind((SENDER, SENDER_PORT))
    failures = []

    def serve():
        try:
            connection, _ = listener.accept()
            with connection:
                server_side(connection)
        except Exception as e:
            failures.append(e)

    server = threading.Thread(target=serve, daemon=True)
    server.start()
    with listener, client:
        client.settimeout(60)
        client.connect((RECEIVER, RECEIVER_PORT))
        client_side(client)
        server.join(60)
    if server.is_alive():
        raise CheckFailed("the receiving application never finished")
    if failures:
        raise failures[0]


def attempt(*, listening):
    """Try to open one connection that must fail. Returns what the client was told."""
    with contextlib.ExitStack() as cleanup:
        if listening:
            with inside("receiver"):
                listener = cleanup.enter_context(socket.socket())
            listener.bind((RECEIVER, RECEIVER_PORT))
            listener.listen()
        with inside("sender"):
            client = cleanup.enter_context(socket.socket())
        client.bind((SENDER, SENDER_PORT))
        started = time.monotonic()
        try:
            client.connect((RECEIVER, RECEIVER_PORT))
        except OSError as e:
            return told(e, started)
    raise CheckFailed("the connection opened")


def told(error, started):
    """An error as an application sees it, and how long the call took to return it."""
    return {"error": f"{errno.errorcode[error.errno]} ({os.strerror(error.errno)})",
            "after_ms": round((time.monotonic() - started) * 1000, 1)}


def read_exactly(connection, size):
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(min(65536, size - len(data)))
        if not chunk:
            raise CheckFailed(f"connection closed after {len(data)} of {size} bytes")
        data.extend(chunk)
    return bytes(data)


def read_to_end(connection):
    data = bytearray()
    while chunk := connection.recv(65536):
        data.extend(chunk)
    return bytes(data)


def upload(data, info=None):
    """The default conversation: connect, send everything, close."""

    def send(client):
        if info:
            info.watch(client)
        client.sendall(data)
        client.shutdown(socket.SHUT_WR)
        read_to_end(client)
        if info:
            info.finish()

    def receive(connection):
        require(read_to_end(connection) == data, "the data did not arrive intact")

    converse(send, receive)


def upload_with_reply(data, reply=b"All data received.\n"):
    """Send everything, wait for the receiving application's answer, close."""

    def send(client):
        client.sendall(data)
        require(read_exactly(client, len(reply)) == reply, "wrong reply")
        client.shutdown(socket.SHUT_WR)
        read_to_end(client)

    def receive(connection):
        require(read_exactly(connection, len(data)) == data,
                "the data did not arrive intact")
        connection.sendall(reply)
        read_to_end(connection)

    converse(send, receive)


def record(name, summary, *, conversation, fault, check, delay=0.020, rate=10e6,
           sysctls=None, far_mtu=1500, states=False, tcp_info=False):
    """Run one scenario, check its captures, and only then save them.

    With states=True, `ss` runs throughout. The check then gets two more
    arguments: the StateLog, and whatever the conversation returned.

    With tcp_info=True, the conversation gets an InfoLog to watch the sending
    socket with, and the check gets that log as one more argument.
    """
    enter_sandbox()
    no_fault = "--no-fault" in sys.argv
    applied = build_network({**SYSCTLS, **(sysctls or {})}, far_mtu)
    wire = Wire(delay, rate, (lambda packet: None) if no_fault else fault)
    wire.start()
    before = {ns: counters(ns) for ns in ("sender", "receiver")}

    with tempfile.TemporaryDirectory() as tmp:
        raw = {end: Path(tmp) / f"{end}.pcap" for end in ("sender", "receiver")}
        clock = ClockWatch()
        clock.start()
        with capture("sender", raw["sender"]), capture("receiver", raw["receiver"]):
            log = StateLog() if states else None
            if log:
                log.start()
                time.sleep(0.1)
            info = InfoLog() if tcp_info else None
            seen = conversation(info) if info else conversation()
            if log:
                log.finish()
        clock.stop()
        wire.stop()
        moved = {ns: changed(before[ns], counters(ns)) for ns in before}
        frames = {end: read_capture(path) for end, path in raw.items()}

        show(frames["sender"])
        extra = (log, seen) if log else (info,) if info else ()
        if log:
            state_text = log.text(frames["sender"][0]["epoch"])
            print(f"\n{state_text}")
        result = check(frames["sender"], frames["receiver"], wire.faults, moved, *extra)
        print("\nCHECK PASSED")
        for key, value in result.items():
            print(f"  {key}: {value}")
        clock.verify()
        if no_fault or "--dry-run" in sys.argv:
            print("Nothing saved.")
            return

        folder = LAB / "captures" / name
        folder.mkdir(parents=True, exist_ok=True)
        path_text = (f"{delay * 1000:g} ms delay each way, {rate / 1e6:g} Mbit/s, "
                     f"router egress MTU {far_mtu}")
        for end, path in raw.items():
            comment = (f"Staged in a lab by EventHelix (tcp-lab/{Path(sys.argv[0]).name}). "
                       f"{summary} Captured at the {end}. Path: {path_text}. "
                       f"Linux {platform.release()}.")
            run("editcap", "-F", "pcapng", "--capture-comment", comment, str(path),
                str(folder / f"{name}-{end}.pcapng"))
        if log:
            (folder / f"{name}-states.txt").write_text(state_text)
        if info:
            (folder / f"{name}-tcpinfo.csv").write_text(
                info.text(frames["sender"][0]["epoch"]))
        (folder / f"{name}.json").write_text(json.dumps({
            "scenario": name, "summary": summary,
            "recorded_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "kernel": platform.release(), "python": platform.python_version(),
            "path": {"one_way_delay_ms": delay * 1000, "rate_mbit_s": rate / 1e6,
                     "router_egress_mtu": far_mtu},
            "clock": {"rate_error": round(clock.rate_error, 6),
                      "largest_step_ms": round(clock.largest_step * 1000, 3)},
            "sysctls": applied, "faults": wire.faults, "check": result,
            **({"application": seen} if seen else {}),
            **({"tcp_info_samples": info.samples, "tcp_cubic": cubic_parameters()}
               if info else {}),
            "kernel_counters": moved,
            "frames": {end: len(f) for end, f in frames.items()},
        }, indent=2) + "\n")
        print(f"Saved {folder}")


def main(**scenario):
    try:
        record(**scenario)
    except CheckFailed as e:
        sys.exit(f"\nCHECK FAILED: {e}")


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


def data_frames(frames, seq=None):
    """Data segments from the sender, or only those starting at one sequence number."""
    return [f for f in frames if f["tcp"] and f["from_sender"] and f["len"]
            and (seq is None or f["seq"] == seq)]


def acks(frames, number=None):
    """Pure ACKs from the receiver, or only those carrying one ACK number."""
    return [f for f in frames if f["tcp"] and not f["from_sender"] and not f["len"]
            and "S" not in f["flags"] and "F" not in f["flags"]
            and (number is None or f["ack"] == number)]


def require_counters(counters, expected):
    for name, value in expected.items():
        require(counters.get(name, 0) == value,
                f"{name} is {counters.get(name, 0)}, not {value}")


def bursts(frames, quiet=60):
    """Sizes of the groups of data segments that `quiet` ms or more of silence set apart.

    On a long path that the window doesn't fill, each group is one round trip.
    """
    groups, last = [], None
    for f in data_frames(frames):
        if last is None or f["ms"] - last >= quiet:
            groups.append([])
        groups[-1].append(f)
        last = f["ms"]
    return groups


def handshake_rtt(sender):
    return sender[1]["ms"] - sender[0]["ms"]


def show(frames):
    print(f"{'#':>3} {'ms':>9}  {'':2} {'seq':>6} {'len':>5} {'ack':>6} {'win':>6}  notes")
    for f in frames:
        arrow = "->" if f["from_sender"] else "<-"
        sack = " ".join(f"SACK {a}-{b}" for a, b in f["sack"])
        label = " ".join(p for p in (f["flags"], sack, tag(f["info"])) if p)
        if f["tcp"]:
            print(f"{f['frame']:>3} {f['ms']:9.3f}  {arrow} {f['seq']:>6} {f['len']:>5} "
                  f"{f['ack'] if f['ack'] is not None else '':>6} {f['window']:>6}  {label}")
        else:
            print(f"{f['frame']:>3} {f['ms']:9.3f}  {arrow} {f['info']}")


def tag(info):
    """Wireshark's own bracketed verdict, such as [TCP Dup ACK 25#1]."""
    return info[:info.index("]") + 1] if info.startswith("[") else ""
