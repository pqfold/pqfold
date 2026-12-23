#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the S2B single-stream comparison, or an isolated container worker."""

import argparse
import ctypes
import datetime
import hashlib
import json
import math
import os
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
from pathlib import Path
from statistics import median

SIZE = 65536
LIMIT = 90
ROLLBACK_LEASE = 1
ROLLBACK_PROBE_S = 20
CLIENT = "172.30.1.2"
CLIENT_ROAMING = "172.30.1.3"
SERVER = "172.30.2.2"
ROUTER_A = "172.30.1.254"
ROUTER_B = "172.30.2.254"
UDP_PORT = 40100
TCP_PORT = 30100
STORE = Path("/run/pqfold-store")
WORKER = "/opt/bench/bench.py"
GROUP = "SecP384r1MLKEM1024"
DATA = hashlib.shake_256(b"PQ-Fold S2B-2 deterministic stream").digest(SIZE)
DIGEST = hashlib.sha256(DATA).hexdigest()
ACK = ("OK:" + DIGEST + "\n").encode("ascii")
PROFILES = {
    "0%": ["delay", "10ms"],
    "15%": ["delay", "10ms", "loss", "random", "15%"],
    "30%": ["delay", "10ms", "loss", "random", "30%"],
    "40%": ["delay", "10ms", "loss", "random", "40%"],
    "gemodel": ["delay", "10ms", "loss", "gemodel", "5%", "25%", "90%", "10%"],
}
SYSTEMS = ("pqfold_f0", "pqfold_f20", "openssl_pqtls", "openssl_pqquic", "wireguard_tcp")
SCENARIOS = ("roaming", "tun", "rollback")
PRESETS = {
    "evaluator": {"runs": 3, "profiles": ["30%", "gemodel"],
                  "systems": ["openssl_pqtls", "openssl_pqquic", "wireguard_tcp", "pqfold_f0"]},
}


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("90-second trial deadline exceeded")
    return seconds


def read_exact_socket(sock, length, deadline):
    data = bytearray()
    while len(data) < length:
        sock.settimeout(remaining(deadline))
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise RuntimeError(f"TCP EOF after {len(data)}/{length} bytes")
        data.extend(chunk)
    return bytes(data)


def pipe_io(fd, *, data=None, length=None, deadline):
    os.set_blocking(fd, False)
    result = bytearray()
    offset = 0
    with selectors.DefaultSelector() as selector:
        selector.register(fd, selectors.EVENT_WRITE if data is not None else selectors.EVENT_READ)
        while offset < len(data) if data is not None else len(result) < length:
            if not selector.select(remaining(deadline)):
                raise TimeoutError("TLS pipe timed out")
            try:
                if data is not None:
                    offset += os.write(fd, data[offset:offset + 16384])
                else:
                    chunk = os.read(fd, min(16384, length - len(result)))
                    if not chunk:
                        raise RuntimeError(f"TLS EOF after {len(result)}/{length} bytes")
                    result.extend(chunk)
            except BlockingIOError:
                continue
    return bytes(result)


def terminate(proc):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    for pipe in (proc.stdin, proc.stdout):
        if pipe is not None:
            pipe.close()


def read_log(file):
    file.flush()
    file.seek(0)
    return file.read().decode("utf-8", errors="replace")


def max_generation(stderr):
    generations = []
    for line in stderr.splitlines():
        if line.startswith("{"):
            try:
                record = json.loads(line)
                if isinstance(record.get("gen"), int):
                    generations.append(record["gen"])
            except (json.JSONDecodeError, AttributeError):
                continue
    return max(generations) if generations else None


def prepare(config):
    STORE.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(STORE / "identity.wrap", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(os.urandom(32))
    subprocess.run(
        ["pqfold_tunnel", "--generate-identity", "--key-file", str(STORE / "identity.key"),
         "--wrap-key-file", str(STORE / "identity.wrap")],
        check=True, timeout=30
    )
    identity = subprocess.run(
        ["pqfold_tunnel", "--print-identity", "--key-file", str(STORE / "identity.key"),
         "--wrap-key-file", str(STORE / "identity.wrap")],
        capture_output=True, text=True, check=True, timeout=30
    )
    fields = dict(line.split("=", 1) for line in identity.stdout.splitlines())
    if not re.fullmatch(r"[0-9a-f]{64}", fields.get("ed_pk", "")):
        raise RuntimeError("invalid Ed25519 public key")
    if not re.fullmatch(r"[0-9a-f]{5184}", fields.get("mldsa_pk", "")):
        raise RuntimeError("invalid ML-DSA public key")
    if config["role"] == "server":
        subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-87",
                        "-out", str(STORE / "tls.key")],
                       check=True, stdout=subprocess.DEVNULL, timeout=30)
        subprocess.run([
            "openssl", "req", "-x509", "-new", "-key", str(STORE / "tls.key"),
            "-subj", "/CN=localhost",
            "-out", str(STORE / "tls.crt"), "-days", "1",
        ], check=True, stdout=subprocess.DEVNULL, timeout=30)
        fields["certificate"] = (STORE / "tls.crt").read_text(encoding="ascii")
    fields["openssl"] = subprocess.check_output(["openssl", "version"], text=True).strip()
    fields["providers"] = subprocess.check_output(
        ["openssl", "list", "-providers", "-provider", "default"],
        text=True,
    )
    match = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", fields["openssl"])
    if not match or tuple(map(int, match.groups())) < (3, 5, 0) or tuple(map(int, match.groups())) >= (3, 7, 0):
        raise RuntimeError(f"OpenSSL 3.5 or 3.6 required: {fields['openssl']}")
    return fields


def store_directory(config):
    return Path("/tmp") if config["store_fs"] == "overlayfs" else STORE


def tunnel_command(config, role):
    peer = config["peer"]
    counter = store_directory(config) / (config["token"] + ".counter")
    if counter.exists():
        raise RuntimeError("counter already exists; refusing to reuse it")
    common = [
        "--peer-ed", peer["ed_pk"], "--peer-mldsa", peer["mldsa_pk"],
        "--key-file", str(STORE / "identity.key"),
        "--wrap-key-file", str(STORE / "identity.wrap"), "--store", str(counter),
        "--store-key", os.urandom(32).hex(), "--allow-roaming",
        "--store-lease", str(config.get("store_lease", 64)),
        "--fold-interval", str(config["fold"]), "--stats-ms", "50",
    ]
    if role == "server":
        command = ["pqfold_tunnel", "--server", "0.0.0.0", str(UDP_PORT), *common]
        mode = ["--tcp-connect", f"127.0.0.1:{TCP_PORT}"]
    else:
        command = ["pqfold_tunnel", "--client", config.get("relay_host", SERVER),
                   str(config.get("relay_port", UDP_PORT)), *common]
        mode = ["--tcp-listen", f"127.0.0.1:{TCP_PORT}"]
    return command + (["--tun", "tun0"] if config.get("scenario") == "tun" else mode)


def watch_store_directory(path):
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify_init1")
    if libc.inotify_add_watch(fd, os.fsencode(path), 0xc0) < 0:
        error = ctypes.get_errno()
        os.close(fd)
        raise OSError(error, "inotify_add_watch")
    return fd


def count_store_renames(fd, name):
    count = 0
    while True:
        try:
            data = os.read(fd, 65536)
        except BlockingIOError:
            return count
        offset = 0
        while offset < len(data):
            _, mask, _, length = struct.unpack_from("=iIII", data, offset)
            if mask & 0x4000:
                raise RuntimeError("inotify queue overflow; commit count is unreliable")
            event_name = data[offset + 16:offset + 16 + length].split(b"\0", 1)[0]
            if mask & 0x80 and event_name == os.fsencode(name):
                count += 1
            offset += 16 + length


def stats_samples(text):
    samples = []
    for line in text.splitlines():
        if line.startswith("{"):
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    samples.append(record)
            except json.JSONDecodeError:
                continue
    return samples


def timing(stderr, started, elapsed):
    active = next((sample["ts_ms"] for sample in stats_samples(stderr)
                   if sample.get("state") == 1 and isinstance(sample.get("ts_ms"), int)),
                  None)
    if active is None or elapsed is None:
        return None, None
    init = round(active - started * 1000, 2)
    if init < 0 or init > elapsed:
        return None, None
    return init, round(elapsed - init, 2)


class RoamingRelay:
    def __init__(self):
        self.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.front.bind(("127.0.0.1", 0))
        self.back = self.new_back(CLIENT)
        self.old_ip = self.back.getsockname()[0]
        self.old_port = self.back.getsockname()[1]
        self.new_ip = None
        self.new_port = None
        self.responses_after_switch = 0
        self.switch_requested = threading.Event()
        self.switched = threading.Event()
        self.stop_requested = threading.Event()
        self.error = None
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    @staticmethod
    def new_back(address):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((address, 0))
        sock.connect((SERVER, UDP_PORT))
        return sock

    def run(self):
        client = None
        try:
            while not self.stop_requested.is_set():
                if self.switch_requested.is_set() and not self.switched.is_set():
                    new_back = self.new_back(CLIENT_ROAMING)
                    self.new_ip = new_back.getsockname()[0]
                    self.new_port = new_back.getsockname()[1]
                    self.back.close()
                    self.back = new_back
                    self.switched.set()
                with selectors.DefaultSelector() as selector:
                    selector.register(self.front, selectors.EVENT_READ, "front")
                    selector.register(self.back, selectors.EVENT_READ, "back")
                    for key, _ in selector.select(0.02):
                        if key.data == "front":
                            data, client = self.front.recvfrom(65535)
                            self.back.send(data)
                        elif client is not None:
                            data = self.back.recv(65535)
                            self.front.sendto(data, client)
                            if self.switched.is_set():
                                self.responses_after_switch += 1
        except OSError as exc:
            self.error = str(exc)
            self.switched.set()

    def switch(self, deadline):
        self.switch_requested.set()
        if not self.switched.wait(remaining(deadline)):
            raise TimeoutError("UDP relay port switch timed out")
        if self.error or self.new_ip == self.old_ip or self.new_port == self.old_port:
            raise RuntimeError(f"UDP relay switch failed: {self.error}")

    def close(self):
        self.stop_requested.set()
        self.thread.join(timeout=2)
        self.front.close()
        self.back.close()
        if self.thread.is_alive():
            raise RuntimeError("UDP relay did not stop")


def wait_active(proc, log, deadline):
    while True:
        if proc.poll() is not None:
            raise RuntimeError(f"tunnel exited with status {proc.returncode}")
        text = os.pread(log.fileno(), os.fstat(log.fileno()).st_size, 0).decode(
            "utf-8", errors="replace")
        if any(s.get("state") == 1 for s in stats_samples(text)):
            return
        time.sleep(min(0.05, remaining(deadline)))


def tun_trial(config):
    role = config["role"]
    deadline = time.monotonic() + LIMIT
    proc = None
    listener = None
    conn = None
    result = {"status": "ERROR", "sha256_ok": False}
    payload = DATA
    with tempfile.TemporaryFile() as err, tempfile.TemporaryFile() as out:
        try:
            proc = subprocess.Popen(tunnel_command(config, role), stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=err, start_new_session=True)
            while True:
                if proc.poll() is not None:
                    raise RuntimeError(f"tunnel exited with status {proc.returncode}")
                check = subprocess.run(["ip", "link", "show", "dev", "tun0"],
                                       capture_output=True)
                if check.returncode == 0:
                    break
                time.sleep(min(0.05, remaining(deadline)))
            address = "10.200.0.1/24" if role == "client" else "10.200.0.2/24"
            subprocess.run(["ip", "addr", "replace", address, "dev", "tun0"], check=True)
            subprocess.run(["ip", "link", "set", "dev", "tun0", "mtu", "1200", "up"],
                           check=True)
            if role == "server":
                listener = socket.socket()
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("10.200.0.2", TCP_PORT))
                listener.listen(1)
            wait_active(proc, err, deadline)
            if role == "server":
                listener.settimeout(remaining(deadline))
                conn, _ = listener.accept()
                received = read_exact_socket(conn, len(payload), deadline)
                digest = hashlib.sha256(received).hexdigest()
                conn.sendall(("OK:" + digest + "\n").encode())
                result["sha256_ok"] = received == payload
                wait_for_confirmation(config["token"], deadline)
            else:
                ping = subprocess.run(["ping", "-c", "3", "-W", "3", "10.200.0.2"],
                                      capture_output=True, text=True,
                                      timeout=remaining(deadline))
                result["ping"] = ping.stdout + ping.stderr
                if ping.returncode:
                    raise RuntimeError(f"TUN ping failed: {ping.returncode}")
                conn = socket.create_connection(("10.200.0.2", TCP_PORT),
                                                timeout=remaining(deadline))
                conn.settimeout(remaining(deadline))
                conn.sendall(payload)
                response = read_exact_socket(conn, len(ACK), deadline)
                result["sha256_ok"] = response == (
                    "OK:" + hashlib.sha256(payload).hexdigest() + "\n").encode()
            if not result["sha256_ok"]:
                raise RuntimeError("TUN SHA-256 mismatch")
            result["status"] = "PASS"
        except (OSError, RuntimeError, subprocess.SubprocessError, TimeoutError) as exc:
            result["status"] = "TIMEOUT" if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)) else "ERROR"
            result["error"] = str(exc)
        finally:
            if conn is not None:
                conn.close()
            if listener is not None:
                listener.close()
            terminate(proc)
            result["stderr"] = read_log(err)
            if "PQ-Fold status" in result["stderr"] or "FORK_LOCKED" in result["stderr"]:
                result["status"] = "ERROR"
                result["error"] = "PQ-Fold reported an error; see stderr"
    return result


def tls_command(role):
    common = ["-tls1_3", "-groups", GROUP, "-provider", "default"]
    if role == "server":
        return ["openssl", "s_server", "-accept", f"{SERVER}:{TCP_PORT}", "-quiet",
                "-cert", str(STORE / "tls.crt"), "-key", str(STORE / "tls.key"), *common]
    return ["openssl", "s_client", "-connect", f"{SERVER}:{TCP_PORT}", "-quiet", "-brief",
            "-servername", "localhost", "-verify_hostname", "localhost", "-verify_return_error",
            "-CAfile", str(STORE / "tls.crt"), *common]


def tls_details(log):
    def field(pattern):
        match = re.search(pattern, log, re.IGNORECASE | re.MULTILINE)
        return match.group(1).strip() if match else None
    return {
        "tls_protocol": field(r"^\s*Protocol(?: version)?\s*:\s*([^\r\n]+)"),
        "negotiated_group": field(r"^\s*Negotiated TLS1\.3 group\s*:\s*([^\r\n]+)"),
        "peer_sig_alg": field(r"^\s*(?:Peer signature type|Signature type)\s*:\s*([^\r\n]+)"),
    }


def valid_tls(details):
    signature = re.sub(r"[^a-z0-9]", "", (details["peer_sig_alg"] or "").lower())
    return (details["tls_protocol"] == "TLSv1.3" and details["negotiated_group"] == GROUP
            and signature == "mldsa87")


def wait_for_confirmation(token, deadline):
    marker = STORE / (token + ".confirmed")
    while not marker.exists():
        time.sleep(min(0.05, remaining(deadline)))
    marker.unlink()


def wireguard_setup(mode, config):
    key_path = STORE / (config["token"] + ".wg-key")
    if mode == "wg_prepare":
        private = subprocess.check_output(["wg", "genkey"], text=True)
        fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as file:
            file.write(private)
        public = subprocess.run(["wg", "pubkey"], input=private, text=True,
                                capture_output=True, check=True).stdout.strip()
        return {"public_key": public}
    if mode == "wg_configure":
        role = config["role"]
        subprocess.run(["ip", "link", "add", "wg0", "type", "wireguard"], check=True)
        args = ["wg", "set", "wg0", "listen-port", "51820",
                "private-key", str(key_path), "peer", config["peer_key"],
                "allowed-ips", "10.77.0.2/32" if role == "client" else "10.77.0.1/32"]
        if role == "client":
            args.extend(["endpoint", SERVER + ":51820"])
        subprocess.run(args, check=True)
        addr = "10.77.0.1/30" if role == "client" else "10.77.0.2/30"
        subprocess.run(["ip", "address", "add", addr, "dev", "wg0"], check=True)
        subprocess.run(["ip", "link", "set", "wg0", "up"], check=True)
        return {"configured": True}
    exists = subprocess.run(["ip", "link", "show", "dev", "wg0"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    if exists:
        subprocess.run(["ip", "link", "delete", "dev", "wg0"], check=True)
    key_path.unlink(missing_ok=True)
    return {"removed": True}


def wireguard_trial(config):
    started = time.monotonic()
    deadline = started + LIMIT
    result = {"status": "ERROR", "sha256_ok": False, "elapsed_ms": None,
              "max_gen": None, "stderr": ""}
    listener = conn = None
    try:
        if config["role"] == "server":
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("10.77.0.2", TCP_PORT))
            listener.listen(1)
            listener.settimeout(remaining(deadline))
            conn, _ = listener.accept()
            payload = read_exact_socket(conn, SIZE, deadline)
            digest = hashlib.sha256(payload).hexdigest()
            conn.sendall(("OK:" + digest + "\n").encode())
            result["sha256_ok"] = digest == DIGEST
            if result["sha256_ok"]:
                wait_for_confirmation(config["token"], deadline)
        else:
            conn = socket.create_connection(("10.77.0.2", TCP_PORT), timeout=remaining(deadline))
            conn.settimeout(remaining(deadline))
            conn.sendall(DATA)
            result["sha256_ok"] = read_exact_socket(conn, len(ACK), deadline) == ACK
        if not result["sha256_ok"]:
            raise RuntimeError("WireGuard TCP SHA-256 mismatch")
        result["status"] = "PASS"
    except (OSError, RuntimeError, TimeoutError) as exc:
        result["status"] = "TIMEOUT" if isinstance(exc, (TimeoutError, socket.timeout)) else "ERROR"
        result["error"] = str(exc)
    finally:
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
        if conn is not None:
            conn.close()
        if listener is not None:
            listener.close()
    return result


def quic_trial(config):
    started = time.monotonic()
    deadline = started + LIMIT
    role = config["role"]
    path = Path("/tmp") / (config["token"] + ".quic")
    result = {"status": "ERROR", "sha256_ok": False, "elapsed_ms": None,
              "max_gen": None, "stderr": ""}
    proc = None
    try:
        if role == "client":
            path.write_bytes(DATA)
            (STORE / "tls.crt").write_text(config["certificate"], encoding="ascii")
            command = ["pqquic_bench", "--client", SERVER, str(UDP_PORT),
                       str(STORE / "tls.crt"), str(path)]
        else:
            command = ["pqquic_bench", "--server", SERVER, str(UDP_PORT),
                       str(STORE / "tls.crt"), str(STORE / "tls.key"), str(path), str(SIZE)]
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, result["stderr"] = proc.communicate(timeout=remaining(deadline))
        if proc.returncode:
            raise RuntimeError(f"PQ-QUIC exit {proc.returncode}: {result['stderr']}")
        if role == "client":
            result.update(tls_details(stdout))
            details = {**result, "tls_protocol": "TLSv1.3"}
            if result["tls_protocol"] != "QUICv1" or not valid_tls(details):
                raise RuntimeError("PQ-QUIC negotiation mismatch: " + stdout)
        result["sha256_ok"] = role == "client" or hashlib.sha256(path.read_bytes()).hexdigest() == DIGEST
        if not result["sha256_ok"]:
            raise RuntimeError("PQ-QUIC SHA-256 mismatch")
        result["status"] = "PASS"
        if role == "server":
            wait_for_confirmation(config["token"], deadline)
    except (OSError, RuntimeError, subprocess.SubprocessError, TimeoutError) as exc:
        result["status"] = "TIMEOUT" if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)) else "ERROR"
        result["error"] = str(exc)
    finally:
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
        terminate(proc)
        path.unlink(missing_ok=True)
    return result


def trial(config):
    role = config["role"]
    is_tls = config["kind"] == "openssl_pqtls"
    scenario = config.get("scenario")
    started = time.monotonic()
    deadline = started + LIMIT
    result = {"status": "ERROR", "sha256_ok": False, "elapsed_ms": None,
              "max_gen": None, "stderr": ""}
    proc = None
    listener = None
    conn = None
    relay = None
    watch_fd = None
    with tempfile.TemporaryFile() as err, tempfile.TemporaryFile() as out:
        try:
            if config.get("trace_store") and not is_tls:
                watch_fd = watch_store_directory(store_directory(config))
            if scenario == "roaming" and role == "client":
                relay = RoamingRelay()
                config = {**config, "relay_host": "127.0.0.1",
                          "relay_port": relay.front.getsockname()[1]}
            if is_tls and role == "client":
                (STORE / "tls.crt").write_text(config["certificate"], encoding="ascii")
            if not is_tls and role == "server":
                listener = socket.socket()
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", TCP_PORT))
                listener.listen(1)
            cmd = tls_command(role) if is_tls else tunnel_command(config, role)
            proc = subprocess.Popen(
                cmd, stdin=subprocess.PIPE if is_tls else subprocess.DEVNULL,
                stdout=subprocess.PIPE if is_tls else out, stderr=err,
                start_new_session=True,
            )
            if is_tls:
                if role == "server":
                    payload = pipe_io(proc.stdout.fileno(), length=SIZE, deadline=deadline)
                    digest = hashlib.sha256(payload).hexdigest()
                    pipe_io(proc.stdin.fileno(), data=("OK:" + digest + "\n").encode(),
                            deadline=deadline)
                    result["sha256_ok"] = digest == DIGEST
                else:
                    pipe_io(proc.stdin.fileno(), data=DATA, deadline=deadline)
                    response = pipe_io(proc.stdout.fileno(), length=len(ACK), deadline=deadline)
                    result["sha256_ok"] = response == ACK
            elif role == "server":
                listener.settimeout(remaining(deadline))
                conn, _ = listener.accept()
                if scenario == "roaming":
                    first = read_exact_socket(conn, 16384, deadline)
                    conn.sendall(b"GO\n")
                    payload = first + read_exact_socket(conn, SIZE - len(first), deadline)
                    digest = hashlib.sha256(payload).hexdigest()
                    conn.sendall(("OK:" + digest + "\n").encode())
                    result["sha256_ok"] = digest == DIGEST
                else:
                    count = 2 if scenario == "rollback" else 1
                    result["sha256_ok"] = True
                    for _ in range(count):
                        payload = read_exact_socket(conn, SIZE, deadline)
                        digest = hashlib.sha256(payload).hexdigest()
                        conn.settimeout(remaining(deadline))
                        conn.sendall(("OK:" + digest + "\n").encode())
                        result["sha256_ok"] &= digest == DIGEST
                    if scenario == "rollback":
                        # A fail-closed client never delivers the post-rollback transfer.
                        probe = min(time.monotonic() + ROLLBACK_PROBE_S + 5, deadline)
                        try:
                            payload = read_exact_socket(conn, SIZE, probe)
                            conn.settimeout(remaining(deadline))
                            conn.sendall(("OK:" + hashlib.sha256(payload).hexdigest()
                                          + "\n").encode())
                            result["rollback_third_received"] = True
                        except (TimeoutError, OSError, RuntimeError):
                            result["rollback_third_received"] = False
            else:
                while conn is None:
                    if proc.poll() is not None:
                        raise RuntimeError(f"tunnel exited with status {proc.returncode}")
                    try:
                        conn = socket.create_connection(("127.0.0.1", TCP_PORT),
                                                        timeout=min(remaining(deadline), 1))
                    except (ConnectionRefusedError, socket.timeout):
                        time.sleep(min(0.1, remaining(deadline)))
                if scenario == "roaming":
                    conn.settimeout(remaining(deadline))
                    conn.sendall(DATA[:16384])
                    if read_exact_socket(conn, 3, deadline) != b"GO\n":
                        raise RuntimeError("roaming pre-switch acknowledgement mismatch")
                    relay.switch(deadline)
                    conn.settimeout(remaining(deadline))
                    conn.sendall(DATA[16384:])
                    result["sha256_ok"] = read_exact_socket(conn, len(ACK), deadline) == ACK
                    result["roaming"] = {"old_ip": relay.old_ip, "new_ip": relay.new_ip,
                                         "old_port": relay.old_port, "new_port": relay.new_port,
                                         "responses_new_port": relay.responses_after_switch}
                    result["roamed"] = relay.responses_after_switch > 0
                    if not result["roamed"]:
                        raise RuntimeError("no server response received on new UDP port")
                elif scenario == "rollback":
                    counter = store_directory(config) / (config["token"] + ".counter")
                    for index in range(2):
                        conn.settimeout(remaining(deadline))
                        conn.sendall(DATA)
                        response = read_exact_socket(conn, len(ACK), deadline)
                        if response != ACK:
                            raise RuntimeError("rollback-stage SHA-256 mismatch")
                        if index == 0:
                            old = counter.read_bytes()
                    advanced = counter.read_bytes()
                    if old == advanced:
                        raise RuntimeError("counter did not advance")
                    replacement = counter.with_suffix(".rollback")
                    replacement.write_bytes(old)
                    os.replace(replacement, counter)
                    rollback = {
                        "counter_path": str(counter), "store_lease": config["store_lease"],
                        "old_sha256": hashlib.sha256(old).hexdigest(),
                        "advanced_sha256": hashlib.sha256(advanced).hexdigest(),
                        "restored_old": counter.read_bytes() == old,
                    }
                    result["rollback"] = rollback
                    result["sha256_ok"] = True
                    probe = min(time.monotonic() + ROLLBACK_PROBE_S, deadline)
                    try:
                        conn.settimeout(remaining(probe))
                        conn.sendall(DATA)
                        response = read_exact_socket(conn, len(ACK), probe)
                        rollback["third_transfer"] = "delivered" if response == ACK else "mismatch"
                    except (TimeoutError, OSError, RuntimeError) as exc:
                        rollback["third_transfer"] = f"failed: {type(exc).__name__}: {exc}"
                    try:
                        proc.wait(timeout=min(2, remaining(deadline)))
                    except subprocess.TimeoutExpired:
                        pass
                    rollback["tunnel_exit_status"] = proc.poll()
                    rollback["fail_closed"] = rollback["third_transfer"] != "delivered"
                else:
                    conn.settimeout(remaining(deadline))
                    conn.sendall(DATA)
                    response = read_exact_socket(conn, len(ACK), deadline)
                    result["sha256_ok"] = response == ACK
            result["status"] = "PASS" if result["sha256_ok"] else "ERROR"
            if scenario == "rollback" and role == "client" and not result["rollback"]["fail_closed"]:
                result["status"] = "ERROR"
                result["error"] = "valid older counter was restored and another transfer succeeded"
            if not result["sha256_ok"]:
                result["error"] = "SHA-256 confirmation mismatch"
            if role == "server" and result["sha256_ok"]:
                wait_for_confirmation(config["token"], deadline)
            if role == "client":
                result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
        except (TimeoutError, socket.timeout, subprocess.TimeoutExpired) as exc:
            result["status"] = "TIMEOUT"
            result["error"] = str(exc)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            if result["elapsed_ms"] is None:
                result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
            if conn is not None:
                conn.close()
            if listener is not None:
                listener.close()
            terminate(proc)
            if watch_fd is not None:
                try:
                    result["store_renames"] = count_store_renames(
                        watch_fd, config["token"] + ".counter")
                finally:
                    os.close(watch_fd)
            result["stderr"] = read_log(err)
            if is_tls and role == "client":
                result.update(tls_details(result["stderr"]))
                if not valid_tls(result):
                    result["status"] = "ERROR"
                    result["error"] = "TLS negotiation mismatch: " + json.dumps({
                        key: result[key] for key in ("tls_protocol", "negotiated_group", "peer_sig_alg")
                    })
            result["max_gen"] = max_generation(result["stderr"])
            if role == "client" and not is_tls:
                result["init_ms"], result["transfer_ms"] = timing(
                    result["stderr"], started, result["elapsed_ms"])
            if relay is not None:
                relay.close()
            if "PQ-Fold status" in result["stderr"] or "FORK_LOCKED" in result["stderr"]:
                if scenario == "rollback" and role == "client" and \
                        result.get("rollback", {}).get("fail_closed"):
                    result["rollback"]["stderr_error"] = next(
                        line for line in result["stderr"].splitlines()
                        if "PQ-Fold status" in line or "FORK_LOCKED" in line)
                else:
                    result["status"] = "ERROR"
                    result["error"] = "PQ-Fold reported an error; see stderr"
    return result


def fsync_control(config):
    iterations = config["runs"]
    filesystem = subprocess.check_output(["stat", "-f", "-c", "%T", "/tmp"], text=True).strip()
    if filesystem == "tmpfs":
        raise RuntimeError("fsync control requires a non-tmpfs filesystem")
    samples = []
    with tempfile.TemporaryDirectory(prefix="pqfold-fsync-", dir="/tmp") as directory:
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for index in range(iterations):
                start = time.perf_counter_ns()
                path = Path(directory) / "counter.new"
                with path.open("xb") as file:
                    file.write(index.to_bytes(8, "little") + b"\0" * 120)
                    file.flush()
                    before_file = time.perf_counter_ns()
                    os.fsync(file.fileno())
                    file_ms = (time.perf_counter_ns() - before_file) / 1e6
                os.replace(path, Path(directory) / "counter")
                before_dir = time.perf_counter_ns()
                os.fsync(directory_fd)
                dir_ms = (time.perf_counter_ns() - before_dir) / 1e6
                samples.append({"file_fsync_ms": file_ms, "dir_fsync_ms": dir_ms,
                                "total_ms": (time.perf_counter_ns() - start) / 1e6})
        finally:
            os.close(directory_fd)
    return {"filesystem": filesystem, "runs": iterations, "fsync_calls": 2 * iterations,
            "file_bytes": 128, "samples": samples}


def worker(mode):
    config = json.load(sys.stdin)
    if mode == "prepare":
        return prepare(config)
    if mode == "fsync":
        return fsync_control(config)
    if mode in ("wg_prepare", "wg_configure", "wg_cleanup"):
        return wireguard_setup(mode, config)
    if mode == "confirm":
        path = STORE / (config["token"] + ".confirmed")
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        return {"confirmed": True}
    if mode == "stop":
        path = STORE / (config["token"] + ".pid")
        if path.exists():
            pid = int(path.read_text(encoding="ascii"))
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        return {"stopped": True}
    path = STORE / (config["token"] + ".pid")
    path.write_text(str(os.getpid()), encoding="ascii")

    def interrupted(_signum, _frame):
        raise InterruptedError("worker stopped by orchestrator")

    signal.signal(signal.SIGTERM, interrupted)
    try:
        if config.get("scenario") == "tun":
            return tun_trial(config)
        if config["kind"] == "wireguard_tcp":
            return wireguard_trial(config)
        if config["kind"] == "openssl_pqquic":
            return quic_trial(config)
        return trial(config)
    finally:
        path.unlink(missing_ok=True)


class Bench:
    def __init__(self, output, commit, seed):
        self.project = "pqfold-s2b-" + uuid.uuid4().hex[:12]
        self.image = self.project + ":local"
        self.env = {**os.environ, "PQFOLD_NETEM_IMAGE": self.image}
        self.compose = ["docker", "compose", "-p", self.project, "-f",
                        str(Path(__file__).with_name("docker-compose.yml"))]
        self.output = output
        self.commit = commit
        self.seed = seed
        self.records = []
        self.resilience = []
        self.qdiscs = {}
        self.image_id = None
        self.store_fs = "tmpfs"
        self.store_lease = 64
        self.trace_store = False

    def run(self, *args, timeout=120, input_text=None):
        try:
            return subprocess.run([*self.compose, *args], input=input_text, text=True,
                                  capture_output=True, check=True, timeout=timeout, env=self.env)
        except subprocess.CalledProcessError as exc:
            exc.add_note(f"stderr: {exc.stderr}")
            raise

    def exec(self, service, *args, timeout=120, input_text=None):
        return self.run("exec", "-T", service, *args, timeout=timeout, input_text=input_text)

    def worker(self, service, mode, config, timeout=120):
        try:
            result = self.exec(service, "python3", WORKER, "--worker", mode,
                               input_text=json.dumps(config), timeout=timeout)
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(f"{service} {mode} worker failed: {exc.stderr}") from exc
        return json.loads(result.stdout)

    def launch_server(self, config):
        command = [*self.compose, "exec", "-T", "server", "python3", WORKER,
                   "--worker", "trial"]
        proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, env=self.env)
        proc.stdin.write(json.dumps(config))
        proc.stdin.close()
        proc.stdin = None
        return proc

    def stop_worker(self, service, token):
        return self.worker(service, "stop", {"token": token}, timeout=15)

    def setup(self):
        self.run("up", "-d", "--build", timeout=900)
        self.image_id = subprocess.check_output(
            ["docker", "image", "inspect", self.image, "--format", "{{.Id}}"],
            text=True,
        ).strip()
        self.exec("client", "ip", "route", "replace", "172.30.2.0/24", "via", ROUTER_A)
        self.exec("client", "ip", "addr", "add", CLIENT_ROAMING + "/24", "dev", "eth0")
        self.exec("server", "ip", "route", "replace", "172.30.1.0/24", "via", ROUTER_B)
        self.exec("client", "ping", "-c", "1", "-W", "3", SERVER, timeout=10)
        addr = json.loads(self.exec("router", "ip", "-j", "addr", "show").stdout)
        interfaces = {}
        for item in addr:
            for entry in item.get("addr_info", []):
                if entry.get("local") in (ROUTER_A, ROUTER_B):
                    interfaces[entry["local"]] = item["ifname"]
        if set(interfaces) != {ROUTER_A, ROUTER_B} or len(set(interfaces.values())) != 2:
            raise RuntimeError(f"cannot identify router interfaces: {interfaces}")
        self.interfaces = interfaces
        self.client = self.worker("client", "prepare", {"role": "client"})
        self.server = self.worker("server", "prepare", {"role": "server"})
        self.kernel = self.exec("router", "uname", "-r").stdout.strip()
        self.filesystems = {}
        for service in ("client", "server"):
            self.filesystems[service] = {
                path: self.exec(service, "stat", "-f", "-c", "%T", path).stdout.strip()
                for path in ("/run/pqfold-store", "/tmp")
            }
            if self.filesystems[service] != {
                "/run/pqfold-store": "tmpfs", "/tmp": "overlayfs"
            }:
                raise RuntimeError(f"unexpected filesystems on {service}: "
                                   f"{self.filesystems[service]}")
        print(self.server["openssl"], flush=True)
        print(self.server["providers"].strip(), flush=True)
        print("Filesystems:", json.dumps(self.filesystems), flush=True)

    def set_profile(self, name, run_idx=0):
        outputs = {}
        self.seeds = {}
        for ip, interface in self.interfaces.items():
            seed = int.from_bytes(hashlib.sha256(
                f"{self.seed}:{name}:{run_idx}:{ip}".encode()).digest()[:4], "big") or 1
            self.exec("router", "tc", "qdisc", "replace", "dev", interface,
                      "root", "netem", *PROFILES[name], "seed", str(seed))
            self.seeds[ip] = seed
            outputs[ip] = self.exec("router", "tc", "qdisc", "show", "dev", interface).stdout.strip()
            print(f"{name} {interface} ({ip}): {outputs[ip]}", flush=True)
        self.qdiscs[name] = outputs

    def tx_bytes(self):
        return {service: int(self.exec(service, "cat", "/sys/class/net/eth0/statistics/tx_bytes").stdout)
                for service in ("client", "server")}

    def run_trial(self, profile, kind, run_idx, scenario=None):
        token = "s2b" + uuid.uuid4().hex
        if kind != "wireguard_tcp":
            return self._run_trial(profile, kind, run_idx, scenario, token)
        try:
            client = self.worker("client", "wg_prepare", {"token": token})
            server = self.worker("server", "wg_prepare", {"token": token})
            self.worker("server", "wg_configure", {"token": token, "role": "server",
                                                       "peer_key": client["public_key"]})
            self.worker("client", "wg_configure", {"token": token, "role": "client",
                                                       "peer_key": server["public_key"]})
            return self._run_trial(profile, kind, run_idx, scenario, token)
        finally:
            try:
                self.worker("client", "wg_cleanup", {"token": token})
            finally:
                self.worker("server", "wg_cleanup", {"token": token})

    def _run_trial(self, profile, kind, run_idx, scenario, token):
        is_tls = kind == "openssl_pqtls"
        is_pqfold = kind.startswith("pqfold_")
        store_lease = ROLLBACK_LEASE if scenario == "rollback" else self.store_lease
        config = {
            "token": token, "kind": kind, "fold": 20 if kind == "pqfold_f20" else 0,
            "store_fs": "overlayfs" if kind == "pqfold_f0_overlayfs" else self.store_fs,
            "store_lease": store_lease, "trace_store": self.trace_store,
            "scenario": scenario,
        }
        server_config = {**config, "role": "server", "peer": self.client}
        client_config = {**config, "role": "client", "peer": self.server,
                         "certificate": self.server["certificate"]}
        qdiscs = {ip: self.exec("router", "tc", "qdisc", "show", "dev", interface).stdout
                  for ip, interface in self.interfaces.items()}
        before = self.tx_bytes()
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        server = self.launch_server(server_config)
        client_result = None
        server_result = None
        try:
            time.sleep(0.5)
            if server.poll() is not None:
                raise RuntimeError("server worker exited before trial")
            client_result = self.worker("client", "trial", client_config, timeout=LIMIT + 15)
        except (subprocess.SubprocessError, OSError, RuntimeError, ValueError) as exc:
            client_result = {"status": "TIMEOUT" if isinstance(exc, subprocess.TimeoutExpired)
                             else "ERROR", "error": str(exc), "sha256_ok": False,
                             "elapsed_ms": None, "max_gen": None, "stderr": ""}
        finally:
            if client_result["status"] != "PASS":
                self.stop_worker("client", token)
                self.stop_worker("server", token)
            else:
                self.worker("server", "confirm", {"token": token}, timeout=15)
            try:
                stdout, stderr = server.communicate(timeout=LIMIT + 15)
                if server.returncode != 0:
                    raise RuntimeError(f"server worker exit {server.returncode}: {stderr}")
                server_result = json.loads(stdout)
            except (subprocess.TimeoutExpired, ValueError, RuntimeError) as exc:
                self.stop_worker("server", token)
                try:
                    stdout, stderr = server.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    stdout, stderr = server.communicate()
                try:
                    worker_result = json.loads(stdout)
                except (ValueError, TypeError):
                    worker_result = {}
                server_result = {"status": "ERROR", "error": str(exc),
                                 "stderr": worker_result.get("stderr", "") + stderr,
                                 "stdout": stdout, "sha256_ok": False}
        passed = client_result["status"] == server_result["status"] == "PASS"
        if passed and is_pqfold and not scenario and client_result.get("init_ms") is None:
            passed = False
            client_result["status"] = "ERROR"
            client_result["error"] = "no ACTIVE sample before transfer completion"
        cancelled_server = "worker stopped by orchestrator" in server_result.get("error", "")
        status = "PASS" if passed else (
            "TIMEOUT" if client_result["status"] == "TIMEOUT" and cancelled_server
            else "ERROR" if "ERROR" in (client_result["status"], server_result["status"])
            else "TIMEOUT"
        )
        elapsed = client_result.get("elapsed_ms")
        after = self.tx_bytes()
        wire_bytes = sum(after[side] - before[side] for side in before)
        payload_bytes = SIZE
        item = {
            "record_type": "functional" if scenario else "trial",
            "git_commit": self.commit, "timestamp_utc": timestamp, "run_idx": run_idx,
            "system": kind, "tc_qdisc": qdiscs, "netem_seed": self.seeds.copy(),
            "payload_bytes": payload_bytes, "wire_bytes_tx": wire_bytes,
            "wire_overhead_ratio": wire_bytes / payload_bytes, "duration_ms": elapsed,
            "ok": passed, "failure_reason": None if passed else (
                client_result.get("error") or server_result.get("error") or status),
            "sha256_match": bool(client_result.get("sha256_ok") and server_result.get("sha256_ok")),
            "openssl_version": self.server["openssl"] if kind.startswith("openssl_") else None,
            "tls_protocol": client_result.get("tls_protocol") if kind.startswith("openssl_") else None,
            "negotiated_group": client_result.get("negotiated_group") if kind.startswith("openssl_") else None,
            "peer_sig_alg": client_result.get("peer_sig_alg") if kind.startswith("openssl_") else None,
            "profile": profile, "status": status,
            "completion": passed, "elapsed_ms": elapsed,
            "init_ms": client_result.get("init_ms"),
            "transfer_ms": client_result.get("transfer_ms"),
            "goodput_kbps": round((SIZE * 8 / 1000) / (elapsed / 1000), 2)
            if passed and elapsed else None,
            "goodput_kib_s": round((SIZE / 1024) / (elapsed / 1000), 2)
            if passed and elapsed else None,
            "sha256_ok": bool(client_result.get("sha256_ok") and
                              server_result.get("sha256_ok")),
            "store_fs": config["store_fs"] if is_pqfold else None,
            "store_lease": store_lease if is_pqfold else None,
            "store_renames": None if not is_pqfold or not self.trace_store else {
                "client": client_result.get("store_renames"),
                "server": server_result.get("store_renames"),
            },
            "scenario": scenario, "roamed": client_result.get("roamed", False),
            "max_gen": max((n for n in (client_result.get("max_gen"),
                                        server_result.get("max_gen")) if n is not None),
                           default=None),
            "max_gen_basis": "largest 50 ms statistics sample" if is_pqfold else None,
            "client": client_result, "server": server_result,
        }
        self.output.write(json.dumps(item, separators=(",", ":")) + "\n")
        self.output.flush()
        (self.resilience if scenario else self.records).append(item)
        print(json.dumps({k: v for k, v in item.items() if k not in ("client", "server")}),
              flush=True)
        if not passed:
            for name, result in (("CLIENT", client_result), ("SERVER", server_result)):
                print(f"{name}: {result.get('status')}: {result.get('error', '')}",
                      file=sys.stderr, flush=True)
                print("\n".join(result.get("stderr", "").splitlines()[-12:]),
                      file=sys.stderr, flush=True)
        return item

    def cleanup(self):
        self.run("down", "--remove-orphans", timeout=120)
        if self.image_id:
            current = subprocess.run(
                ["docker", "image", "inspect", self.image, "--format", "{{.Id}}"],
                capture_output=True, text=True,
            )
            if current.returncode == 0:
                if current.stdout.strip() != self.image_id:
                    raise RuntimeError("image tag changed; refusing to remove another image")
                subprocess.run(["docker", "image", "rm", self.image],
                               check=True, capture_output=True, text=True)


def percentile(values, fraction):
    if not values:
        return None
    return sorted(values)[math.ceil(len(values) * fraction) - 1]


def failure_upper_bound(failures, total):
    if total <= 0 or failures < 0 or failures > total:
        raise ValueError("invalid failure count")
    if failures == total:
        return 1.0
    low, high = 0.0, 1.0
    for _ in range(80):
        middle = (low + high) / 2
        cdf = sum(math.comb(total, k) * middle ** k * (1 - middle) ** (total - k)
                  for k in range(failures + 1))
        if cdf > 0.05:
            low = middle
        else:
            high = middle
    return (low + high) / 2


def aggregate(records):
    results = {}
    for profile in PROFILES:
        for system in SYSTEMS:
            items = [item for item in records
                     if item["profile"] == profile and item["system"] == system]
            if not items:
                continue
            times = [item["duration_ms"] for item in items if item["completion"]]
            successes = len(times)
            results.setdefault(profile, {})[system] = {
                "n": len(items), "completed": successes,
                "timeouts": sum(item["status"] == "TIMEOUT" for item in items),
                "errors": sum(item["status"] == "ERROR" for item in items),
                "p50_ms": median(times) if times else None,
                "p95_ms": percentile(times, .95),
                "p99_ms": percentile(times, .99),
                "failure_upper_95": failure_upper_bound(len(items) - successes, len(items)),
            }
    return results


def compact_resilience(records):
    fields = ("profile", "scenario", "system", "completion", "status", "failure_reason",
              "payload_bytes", "sha256_ok", "store_fs", "store_lease", "roamed", "max_gen")
    compact = []
    for record in records:
        entry = {field: record.get(field) for field in fields}
        if record.get("client", {}).get("roaming"):
            entry["roaming"] = record["client"]["roaming"]
        if record.get("client", {}).get("rollback"):
            entry["rollback"] = record["client"]["rollback"]
        compact.append(entry)
    return compact


def summary_markdown(records, resilience=()):
    lines = ["| System | Profile | Success/Runs | Median ms | Wire overhead |",
             "|---|---|---|---|---|"]
    for system in SYSTEMS:
        for profile in PROFILES:
            items = [r for r in records if r["system"] == system and r["profile"] == profile]
            if not items:
                continue
            ok = [r for r in items if r.get("completion")]
            ratios = [r["wire_overhead_ratio"] for r in ok if r.get("wire_overhead_ratio") is not None]
            latency = f"{median(r['duration_ms'] for r in ok):.0f}" if ok else "n/a"
            overhead = f"{median(ratios):.2f}x" if ratios else "n/a"
            lines.append(f"| {system} | {profile} | {len(ok)}/{len(items)} | {latency} | {overhead} |")
    if resilience:
        lines += ["", "| Scenario | System | Profile | Status | Detail |", "|---|---|---|---|---|"]
        for r in resilience:
            client = r.get("client", {})
            if r["scenario"] == "rollback":
                rollback = client.get("rollback", {})
                detail = (f"fail_closed={rollback.get('fail_closed')}; "
                          f"lease={r.get('store_lease')}; "
                          f"third_transfer={rollback.get('third_transfer')}; "
                          f"tunnel_exit={rollback.get('tunnel_exit_status')}")
            elif r["scenario"] == "roaming":
                detail = f"roamed={r.get('roamed')}"
            else:
                detail = f"sha256_ok={r.get('sha256_ok')}"
            lines.append(f"| {r['scenario']} | {r['system']} | {r['profile']} | "
                         f"{r['status']} | {detail.replace('|', '/')} |")
    return "\n".join(lines)


def print_table(records):
    def cell(items):
        if not items:
            return "not run"
        successful = [item for item in items if item["ok"]]
        failures = len(items) - len(successful)
        upper = failure_upper_bound(failures, len(items))
        if not successful:
            return f"0/{len(items)}; failures={failures}; upper95={upper:.4f}; latency/overhead n/a"
        times = [item["duration_ms"] for item in successful]
        overhead = median(item["wire_overhead_ratio"] for item in successful)
        return (f"{len(successful)}/{len(items)}; failures={failures}; upper95={upper:.4f}; "
                f"p50/p95/p99={median(times):.2f}/{percentile(times, .95):.2f}/"
                f"{percentile(times, .99):.2f} ms; overhead={overhead:.4f}")

    print("| profile | " + " | ".join(SYSTEMS) + " |")
    print("|---" * (len(SYSTEMS) + 1) + "|", flush=True)
    for profile in PROFILES:
        row = [[r for r in records if r["profile"] == profile
                and r["system"] == kind] for kind in SYSTEMS]
        print("| " + profile + " | " + " | ".join(cell(item) for item in row) + " |", flush=True)


def core_source_hashes(root):
    names = subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "--", "pqfold_v2_cpp/src/internal",
         "pqfold_v2_cpp/include/pqfold_v2.h"], text=True).splitlines()
    names = [name for name in names if name.endswith((".cpp", ".hpp", ".h"))]
    audited = [name for name in names if Path(name).parent.as_posix() == "pqfold_v2_cpp/src/internal"
               or name == "pqfold_v2_cpp/include/pqfold_v2.h"]
    if len(audited) != 41:
        raise RuntimeError(f"expected 41 audited core files, found {len(audited)}")
    return {name: hashlib.sha256((root / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for name in names}


def evaluator_exit_code(results):
    """Baseline failures are expected demo outcomes; only PQ-Fold failures fail the preset."""
    pqfold = [r for r in results if str(r.get("system", "")).startswith("pqfold_")]
    return 0 if pqfold and all(r["completion"] for r in pqfold) else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", choices=["prepare", "trial", "stop", "fsync", "confirm",
                                               "wg_prepare", "wg_configure", "wg_cleanup"])
    parser.add_argument("--smoke", action="store_true", help="run one 0%% trial per system")
    parser.add_argument("--preset", choices=sorted(PRESETS),
                        help="evaluator: 3 runs x {30%%, gemodel} x {openssl_pqtls, "
                             "openssl_pqquic, wireguard_tcp, pqfold_f0}")
    parser.add_argument("--scenario", nargs="+", choices=SCENARIOS,
                        help="run only these pqfold_f0 functional scenarios "
                             "(default profile 0%%, default 1 run)")
    parser.add_argument("--runs", type=int)
    parser.add_argument("--seed", type=int, default=202603)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--profiles", nargs="+", choices=PROFILES)
    parser.add_argument("--systems", nargs="+", choices=SYSTEMS)
    parser.add_argument("--store-fs", choices=["tmpfs", "overlayfs"], default="tmpfs")
    parser.add_argument("--store-lease", type=int, default=64)
    parser.add_argument("--trace-store", action="store_true")
    parser.add_argument("--allow-dirty-core", action="store_true",
                        help="benchmark uncommitted core with recorded source hashes")
    args = parser.parse_args()
    if args.worker:
        try:
            print(json.dumps(worker(args.worker)))
        except Exception:
            traceback.print_exc()
            return 1
        return 0
    if args.preset:
        if args.smoke or args.scenario or args.runs is not None or \
                args.profiles is not None or args.systems is not None:
            parser.error("--preset cannot be combined with --smoke, --scenario, --runs, "
                         "--profiles or --systems")
        preset = PRESETS[args.preset]
        args.runs = preset["runs"]
        args.profiles = list(preset["profiles"])
        args.systems = list(preset["systems"])
    if args.scenario:
        if args.smoke or args.systems is not None:
            parser.error("--scenario cannot be combined with --smoke or --systems")
        if len(set(args.scenario)) != len(args.scenario):
            parser.error("scenarios must not contain duplicates")
    if args.runs is None:
        args.runs = 1 if args.scenario else 30
    if args.runs < 1:
        parser.error("--runs must be positive")
    if not 1 <= args.store_lease <= 1024:
        parser.error("--store-lease must be between 1 and 1024")
    filtered = args.profiles is not None or args.systems is not None or bool(args.scenario)
    if args.smoke and filtered:
        parser.error("--smoke cannot be combined with --profiles or --systems")
    if args.scenario:
        profiles = args.profiles if args.profiles is not None else ["0%"]
        systems = []
    else:
        profiles = args.profiles if args.profiles is not None else list(PROFILES)
        systems = args.systems if args.systems is not None else SYSTEMS
    if len(set(profiles)) != len(profiles) or len(set(systems)) != len(systems):
        parser.error("profiles and systems must not contain duplicates")
    root = Path(__file__).resolve().parents[3]
    commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    dirty = subprocess.check_output(["git", "-C", str(root), "diff", "--name-only", "HEAD", "--",
                                     "pqfold_v2_cpp/src/internal", "pqfold_v2_cpp/include/pqfold_v2.h"],
                                    text=True).strip()
    if dirty and not args.allow_dirty_core:
        raise RuntimeError("audited core differs from HEAD:\n" + dirty)
    core_sources = core_source_hashes(root) if args.allow_dirty_core else None
    output = args.output or (Path(__file__).with_name("results") /
                             ("iter3-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".jsonl"))
    output.parent.mkdir(parents=True, exist_ok=True)
    summary_path = output.with_suffix(".summary.json")
    with summary_path.open("x", encoding="utf-8") as file:
        json.dump({"git_commit": commit, "status": "in_progress"}, file)
    with output.open("x", encoding="utf-8", newline="\n") as log:
        bench = Bench(log, commit, args.seed)
        bench.store_fs = args.store_fs
        bench.store_lease = args.store_lease
        bench.trace_store = args.trace_store
        summary = {
            "git_commit": commit, "status": "in_progress",
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "runs": 1 if args.smoke else args.runs, "seed": args.seed, "preset": args.preset,
            "scenarios": args.scenario,
            "profiles": ["0%"] if args.smoke else profiles, "systems": systems,
            "store_fs": args.store_fs, "store_lease": args.store_lease,
            "trace_store": args.trace_store,
            "benchmark_source_sha256": {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                                        for name in ("bench.py", "Dockerfile", "docker-compose.yml", "fork_check.cpp",
                                                     "pqquic_bench.c", "pmtu_check.py")},
            "comparison": "PQ-Fold UDP/FEC vs OpenSSL PQ-TLS/TCP vs OpenSSL PQ-QUIC vs classical WireGuard/TCP",
            "wireguard_profile": "X25519 + ChaCha20-Poly1305; no PQ KEM or signature",
            "counter_note": ("tmpfs is not rollback- or restart-resistant"
                             if args.store_fs == "tmpfs"
                             else "overlayfs does not protect against full storage or VM rollback"),
            "wire_measurement": "sum of endpoint eth0 tx_bytes deltas from before worker launch through worker shutdown",
            "quantiles": "p50 median; p95 and p99 nearest-rank; successful trials only",
            "confidence": "one-sided 95% exact Clopper-Pearson upper bound on failure fraction",
        }
        if core_sources is not None:
            summary["audited_core"] = {"base_commit": commit, "dirty_files": dirty.splitlines(),
                                       "sha256_lf": core_sources}
        try:
            bench.setup()
            for profile in ([] if args.scenario else ["0%"] if args.smoke else profiles):
                for run_idx in range(1, (1 if args.smoke else args.runs) + 1):
                    for kind in systems:
                        bench.set_profile(profile, run_idx)
                        bench.run_trial(profile, kind, run_idx)
            for profile in (profiles if args.scenario else []):
                for run_idx in range(1, args.runs + 1):
                    for scenario in args.scenario:
                        bench.set_profile(profile, run_idx)
                        bench.run_trial(profile, "pqfold_f0", run_idx, scenario)
            if not args.smoke and not filtered:
                bench.set_profile("0%")
                fsync = bench.worker("client", "fsync", {"runs": args.runs})
                summary["fsync_control"] = fsync
                for profile in ("0%", "30%"):
                    bench.set_profile(profile)
                    for scenario in ("roaming", "tun"):
                        bench.run_trial(profile, "pqfold_f0", 1, scenario)
                bench.set_profile("0%")
                bench.run_trial("0%", "pqfold_f0", 1, "rollback")
                try:
                    fork = bench.exec("client", "pqfold_fork_check", timeout=60)
                    summary["fork_check"] = {"ok": True, "stdout": fork.stdout, "stderr": fork.stderr}
                except subprocess.CalledProcessError as exc:
                    summary["fork_check"] = {"ok": False, "stdout": exc.stdout, "stderr": exc.stderr}
                totals = [sample["total_ms"] for sample in fsync["samples"]]
                print(f"fsync {fsync['filesystem']}: {fsync['fsync_calls']} calls; "
                      f"median/p95 {median(totals):.3f}/{percentile(totals, .95):.3f} ms", flush=True)
            if core_sources is not None and core_source_hashes(root) != core_sources:
                raise RuntimeError("audited core changed during benchmark")
            summary["status"] = "completed"
        finally:
            try:
                bench.cleanup()
            finally:
                summary.update({"qdiscs": bench.qdiscs, "resilience": compact_resilience(bench.resilience),
                                "results": aggregate(bench.records),
                                "openssl": getattr(bench, "server", {}).get("openssl"),
                                "providers": getattr(bench, "server", {}).get("providers"),
                                "kernel": getattr(bench, "kernel", None),
                                "filesystems": getattr(bench, "filesystems", {})})
                summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
                print_table(bench.records)
                print("\n## Summary\n\n" + summary_markdown(bench.records, bench.resilience) + "\n",
                      flush=True)
                print("JSONL:", output, "SUMMARY:", summary_path, flush=True)
    results = bench.records + bench.resilience
    if args.preset == "evaluator":
        return evaluator_exit_code(results)
    fork_ok = args.smoke or filtered or summary.get("fork_check", {}).get("ok", False)
    return 0 if results and fork_ok and all(r["completion"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
