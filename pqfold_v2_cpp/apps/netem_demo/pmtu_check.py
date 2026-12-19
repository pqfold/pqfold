# SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run isolated IPv4/IPv6 PMTU and TUN checks inside a privileged Linux container."""

import errno
import json
import os
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

NS_A, NS_B = "pmtu-a", "pmtu-b"
DEV_A, DEV_B = "pmtu-va", "pmtu-vb"
IP4_A, IP4_B = "192.0.2.1", "192.0.2.2"
IP6_A, IP6_B = "2001:db8:61::1", "2001:db8:61::2"
PORT = 41177
SCRIPT = str(Path(__file__).resolve())


def command(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def ns(namespace, *args, **kwargs):
    return command("ip", "netns", "exec", namespace, *args, **kwargs)


def spawn(namespace, *args, **kwargs):
    return subprocess.Popen(("ip", "netns", "exec", namespace, *args), **kwargs)


def child(namespace, mode, *args, **kwargs):
    return spawn(namespace, sys.executable, SCRIPT, mode, *map(str, args), **kwargs)


def ready(process):
    line = process.stdout.readline()
    if line.strip() != "READY":
        raise RuntimeError(f"child failed to start: {line!r} {process.stderr.read()}")


def finish(process, timeout=30):
    out, err = process.communicate(timeout=timeout)
    if process.returncode:
        raise RuntimeError(f"child exited {process.returncode}: {out}\n{err}")
    return out.strip()


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def set_mtu(value):
    command("ip", "-n", NS_A, "link", "set", DEV_A, "mtu", str(value))
    command("ip", "-n", NS_B, "link", "set", DEV_B, "mtu", str(value))


def fragments(namespace):
    script = (
        "p=open('/proc/net/snmp').read().splitlines(); "
        "i=next(i for i,s in enumerate(p) if s.startswith('Ip: ')); "
        "d=dict(zip(p[i].split()[1:],p[i+1].split()[1:])); "
        "v=dict(line.split() for line in open('/proc/net/snmp6')); "
        "print(d['FragCreates'],v['Ip6FragCreates'])"
    )
    return tuple(map(int, ns(namespace, sys.executable, "-c", script,
                             capture_output=True).stdout.split()))


def capture(namespace, family):
    process = child(namespace, "capture", DEV_B, family, PORT,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True)
    ready(process)
    return process


def capture_result(process):
    process.stdin.write("stop\n")
    process.stdin.flush()
    return json.loads(finish(process))


def create_identity(directory, name):
    key = directory / (name + ".identity")
    wrap = directory / (name + ".wrap")
    fd = os.open(wrap, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(os.urandom(32))
    command("pqfold_tunnel", "--generate-identity", "--key-file", str(key),
            "--wrap-key-file", str(wrap), stdout=subprocess.DEVNULL)
    output = command("pqfold_tunnel", "--print-identity", "--key-file", str(key),
                     "--wrap-key-file", str(wrap), capture_output=True).stdout
    fields = dict(line.split("=", 1) for line in output.splitlines())
    if len(fields.get("ed_pk", "")) != 64 or len(fields.get("mldsa_pk", "")) != 5184:
        raise RuntimeError("invalid identity")
    return key, wrap, fields


def start_tunnel(namespace, role, host, identity, peer, mode):
    key, wrap, _ = identity
    args = ["pqfold_tunnel", "--" + role, host, str(PORT),
            "--key-file", str(key), "--wrap-key-file", str(wrap),
            "--peer-ed", peer["ed_pk"], "--peer-mldsa", peer["mldsa_pk"],
            "--allow-roaming", "--pmtu-df", *mode]
    return spawn(namespace, *args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                 text=True)


def ensure_running(*processes):
    for process in processes:
        if process.poll() is not None:
            raise RuntimeError(f"tunnel exited: {process.stderr.read()}")


def wait_tun(namespace, *processes):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        ensure_running(*processes)
        if subprocess.run(("ip", "-n", namespace, "link", "show", "tun0"),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            return
        time.sleep(0.05)
    raise RuntimeError("TUN device did not appear")


def capture_protocol_cell(server_identity, client_identity):
    receiver = client = None
    try:
        receiver = child(NS_B, "record", IP4_B, PORT,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready(receiver)
        client = start_tunnel(NS_A, "client", IP4_B, client_identity, server_identity[2],
                              ["--tcp-listen", "127.0.0.1:41200"])
        cell = bytes.fromhex(finish(receiver))
        if len(cell) != 576 or cell[0] not in (0x20, 0x21):
            raise RuntimeError("expected an actual PQ-Fold initialization cell")
        return cell.hex()
    finally:
        stop(client)
        stop(receiver)


def ipv4_df_checks(cell):
    for mtu in (600, 604, 1280, 1500):
        set_mtu(mtu)
        before = fragments(NS_A)
        receiver = sniffer = None
        try:
            if mtu != 600:
                receiver = child(NS_B, "receive", IP4_B, PORT, cell,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                ready(receiver)
                sniffer = capture(NS_B, 4)
            result = ns(NS_A, sys.executable, SCRIPT, "send-df", IP4_B, str(PORT), cell,
                        capture_output=True).stdout.strip()
            expected = "EMSGSIZE" if mtu == 600 else "SENT 576"
            if result != expected:
                raise RuntimeError(f"MTU {mtu}: {result!r} != {expected!r}")
            if receiver is not None and finish(receiver) != "RECEIVED 576":
                raise RuntimeError("UDP cell not received intact")
            if sniffer is not None:
                captured = capture_result(sniffer)
                sniffer = None
                if captured["count"] == 0 or captured["bad"]:
                    raise RuntimeError(f"IPv4 DF capture failed: {captured}")
            after = fragments(NS_A)
            if after != before:
                raise RuntimeError(f"fragment counter changed at MTU {mtu}: {before} {after}")
            print(f"IPv4 DF mtu={mtu} {result} fragments=0", flush=True)
        finally:
            stop(sniffer)
            stop(receiver)


def tunnel_trial(family, mtu, server_identity, client_identity, tun):
    set_mtu(mtu)
    before_a, before_b = fragments(NS_A), fragments(NS_B)
    if family == 6 and (before_a[1] or before_b[1]):
        raise RuntimeError(f"IPv6 fragment counters were nonzero before trial: {before_a} {before_b}")
    host = IP4_B if family == 4 else "[" + IP6_B + "]"
    mode_a = ["--tun", "tun0"] if tun else ["--tcp-listen", "127.0.0.1:41200"]
    mode_b = ["--tun", "tun0"] if tun else ["--tcp-connect", "127.0.0.1:41201"]
    echo = server = client = sniffer = None
    try:
        if not tun:
            echo = child(NS_B, "echo", 41201, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True)
            ready(echo)
        sniffer = capture(NS_B, family)
        server = start_tunnel(NS_B, "server", host, server_identity, client_identity[2], mode_b)
        client = start_tunnel(NS_A, "client", host, client_identity, server_identity[2], mode_a)
        if tun:
            for namespace in (NS_A, NS_B):
                wait_tun(namespace, server, client)
                command("ip", "-n", namespace, "link", "set", "tun0", "addrgenmode", "none")
            for namespace, address in ((NS_A, "10.77.0.1/30"), (NS_B, "10.77.0.2/30")):
                command("ip", "-n", namespace, "addr", "add", address, "dev", "tun0")
            for namespace in (NS_A, NS_B):
                command("ip", "-n", namespace, "link", "set", "tun0", "mtu", "1500", "up")
            for size in (449, 1280, 1500):
                ns(NS_A, "ping", "-4", "-c", "1", "-W", "15", "-M", "do", "-s",
                   str(size - 28), "10.77.0.2", stdout=subprocess.DEVNULL, timeout=20)
                ensure_running(server, client)
                print(f"TUN outer=IPv{family} mtu={mtu} inner={size} PASS", flush=True)
        else:
            result = ns(NS_A, sys.executable, SCRIPT, "stream", "41200",
                        capture_output=True, timeout=30).stdout.strip()
            if result != "STREAM 65536":
                raise RuntimeError(f"unexpected stream result {result!r}")
            finish(echo)
            ensure_running(server, client)
            print(f"IPv{family} mtu={mtu} stream=65536 PASS", flush=True)
        captured = capture_result(sniffer)
        sniffer = None
        if captured["count"] == 0 or captured["bad"]:
            raise RuntimeError(f"invalid outer packets: {captured}")
        after_a, after_b = fragments(NS_A), fragments(NS_B)
        if before_a != after_a or before_b != after_b:
            raise RuntimeError(f"fragment counters changed: {before_a} {after_a} {before_b} {after_b}")
        print(f"IPv{family} mtu={mtu} cells={captured['count']} "
              f"outer_bytes={604 if family == 4 else 624} fragments=0"
              f"{' Ip6FragCreates=0' if family == 6 else ''}", flush=True)
    finally:
        for process in (sniffer, client, server, echo):
            stop(process)


def main():
    command("ip", "netns", "add", NS_A)
    command("ip", "netns", "add", NS_B)
    command("ip", "link", "add", DEV_A, "type", "veth", "peer", "name", DEV_B)
    command("ip", "link", "set", DEV_A, "netns", NS_A)
    command("ip", "link", "set", DEV_B, "netns", NS_B)
    for namespace, dev, address in ((NS_A, DEV_A, IP4_A), (NS_B, DEV_B, IP4_B)):
        command("ip", "-n", namespace, "link", "set", "lo", "up")
        command("ip", "-n", namespace, "addr", "add", address + "/24", "dev", dev)
        command("ip", "-n", namespace, "link", "set", dev, "up")
    with tempfile.TemporaryDirectory(prefix="pqfold-pmtu-") as directory:
        root = Path(directory)
        server_identity = create_identity(root, "server")
        client_identity = create_identity(root, "client")
        cell = capture_protocol_cell(server_identity, client_identity)
        ipv4_df_checks(cell)
        for namespace, dev, address in ((NS_A, DEV_A, IP6_A), (NS_B, DEV_B, IP6_B)):
            command("ip", "-n", namespace, "-6", "addr", "add", address + "/64",
                    "dev", dev, "nodad")
        tunnel_trial(6, 1280, server_identity, client_identity, False)
        for family in (4, 6):
            for mtu in (1280, 1500):
                tunnel_trial(family, mtu, server_identity, client_identity, True)


def helper(mode, args):
    if mode in ("receive", "record"):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((args[0], int(args[1])))
            sock.settimeout(10)
            print("READY", flush=True)
            data, _ = sock.recvfrom(1024)
            if mode == "record":
                print(data.hex())
                return
            if data != bytes.fromhex(args[2]):
                raise RuntimeError("incorrect cell contents")
            print(f"RECEIVED {len(data)}")
    elif mode == "send-df":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.IPPROTO_IP, 10, 2)  # IP_MTU_DISCOVER, IP_PMTUDISC_DO
            try:
                amount = sock.sendto(bytes.fromhex(args[2]), (args[0], int(args[1])))
            except OSError as exc:
                if exc.errno != errno.EMSGSIZE:
                    raise
                print("EMSGSIZE")
            else:
                print(f"SENT {amount}")
    elif mode == "capture":
        interface, family, port = args[0], int(args[1]), int(args[2])
        count = bad = 0
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sock:
            sock.bind((interface, 0))
            print("READY", flush=True)
            while True:
                readable, _, _ = select.select([sock, sys.stdin], [], [], 30)
                if not readable:
                    raise RuntimeError("capture timed out")
                if sys.stdin in readable:
                    sys.stdin.readline()
                    break
                packet = sock.recv(65535)
                if family == 4 and len(packet) >= 42 and packet[12:14] == b"\x08\x00":
                    ip = packet[14:]
                    ihl = (ip[0] & 15) * 4
                    if ip[9] != 17 or len(ip) < ihl + 8:
                        continue
                    src, dst, length = struct.unpack_from("!HHH", ip, ihl)
                    if port not in (src, dst):
                        continue
                    count += 1
                    flags = struct.unpack_from("!H", ip, 6)[0]
                    if struct.unpack_from("!H", ip, 2)[0] != 604 or \
                            flags & 0x3fff or not flags & 0x4000 or length != 584:
                        bad += 1
                elif family == 6 and len(packet) >= 62 and packet[12:14] == b"\x86\xdd":
                    ip = packet[14:]
                    if ip[6] != 17:
                        continue
                    src, dst, length = struct.unpack_from("!HHH", ip, 40)
                    if port not in (src, dst):
                        continue
                    count += 1
                    if struct.unpack_from("!H", ip, 4)[0] != 584 or length != 584:
                        bad += 1
        print(json.dumps({"count": count, "bad": bad}))
    elif mode == "echo":
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", int(args[0])))
            listener.listen(1)
            listener.settimeout(25)
            print("READY", flush=True)
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(25)
                remaining = 65536
                while remaining:
                    data = conn.recv(min(remaining, 8192))
                    if not data:
                        raise RuntimeError("early EOF")
                    conn.sendall(data)
                    remaining -= len(data)
    elif mode == "stream":
        deadline = time.monotonic() + 20
        while True:
            try:
                sock = socket.create_connection(("127.0.0.1", int(args[0])), timeout=2)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        payload = bytes(range(256)) * 256
        with sock:
            sock.settimeout(25)
            sock.sendall(payload)
            received = bytearray()
            while len(received) < len(payload):
                chunk = sock.recv(len(payload) - len(received))
                if not chunk:
                    raise RuntimeError("early EOF")
                received.extend(chunk)
            if received != payload:
                raise RuntimeError("stream content mismatch")
        print(f"STREAM {len(received)}")
    else:
        raise RuntimeError(f"unknown helper mode {mode}")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        helper(sys.argv[1], sys.argv[2:])
    else:
        main()
