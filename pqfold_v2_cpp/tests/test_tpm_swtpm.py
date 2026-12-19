# SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
# SPDX-License-Identifier: AGPL-3.0-or-later
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def run(args, **kwargs):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=30, **kwargs)
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed: {result.stderr!r}")
    return result


def port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main(executable):
    with tempfile.TemporaryDirectory(prefix="pqfold-swtpm-") as tmp:
        root = Path(tmp)
        state = root / "state"
        state.mkdir(mode=0o700)
        endpoint = root / "tpm.sock"
        env = dict(os.environ, TPM2TOOLS_TCTI="swtpm:path=" + str(endpoint))
        emulator = subprocess.Popen([
            "swtpm", "socket", "--tpm2", "--tpmstate", "dir=" + str(state),
            "--server", "type=unixio,path=" + str(endpoint),
            "--ctrl", "type=unixio,path=" + str(endpoint) + ".ctrl",
            "--flags", "not-need-init",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        processes = []
        logs = []
        try:
            for _ in range(100):
                if endpoint.exists():
                    break
                if emulator.poll() is not None:
                    raise RuntimeError("swtpm failed: " + emulator.stderr.read().decode())
                time.sleep(0.05)
            else:
                raise RuntimeError("swtpm socket did not appear")
            run(["tpm2_startup", "-c"], env=env)
            attrs = "nt=counter|ownerread|ownerwrite|authread|authwrite"
            run(["tpm2_nvdefine", "0x01500020", "-C", "o", "-s", "8", "-a", attrs], env=env)
            run(["tpm2_nvincrement", "0x01500020", "-C", "0x01500020"], env=env)
            run(["tpm2_nvdefine", "0x01500021", "-C", "o", "-s", "8",
                 "-a", "ownerread|ownerwrite|authread|authwrite"], env=env)

            def counter():
                target = root / "counter.bin"
                run(["tpm2_nvread", "0x01500020", "-C", "0x01500020", "-s", "8",
                     "-o", str(target)], env=env)
                return int.from_bytes(target.read_bytes(), "big")

            key = "a5" * 32
            store = root / "counter.store"
            tpm = ["--tpm-device", "unix:" + str(endpoint), "--tpm-nv-index", "0x01500020",
                   "--tpm-lease", "1", "--store", str(store), "--store-key", key]
            run([executable, "--tpm-provision", *tpm])
            before = counter()
            snapshot = store.read_bytes()
            ordinary = [executable, "--tpm-provision", "--tpm-device", "unix:" + str(endpoint),
                        "--tpm-nv-index", "0x01500021", "--store", str(root / "ordinary"),
                        "--store-key", key]
            if subprocess.run(ordinary, capture_output=True, timeout=30).returncode == 0:
                raise AssertionError("ordinary NV index accepted")
            run(["tpm2_nvdefine", "0x01500022", "-C", "o", "-s", "8",
                 "-a", attrs, "-p", "str:test-auth"], env=env)
            run(["tpm2_nvincrement", "0x01500022", "-C", "0x01500022",
                 "-P", "str:test-auth"], env=env)
            auth = root / "auth"
            fd = os.open(auth, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as file:
                file.write(b"test-auth")
            run([executable, "--tpm-provision", "--tpm-device", "unix:" + str(endpoint),
                 "--tpm-nv-index", "0x01500022", "--tpm-auth-file", str(auth),
                 "--store", str(root / "authenticated"), "--store-key", key])

            identities = []
            for name in ("client", "server"):
                identity, wrap = root / (name + ".identity"), root / (name + ".wrap")
                fd = os.open(wrap, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "wb") as file:
                    file.write(os.urandom(32))
                args = ["--key-file", str(identity), "--wrap-key-file", str(wrap)]
                run([executable, "--generate-identity", *args])
                fields = dict(line.split("=", 1) for line in
                              run([executable, "--print-identity", *args], text=True).stdout.splitlines())
                identities.append((args, fields))

            server_port, client_port = port(), port()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
                receiver.bind(("127.0.0.1", 0))
                receiver.settimeout(0.4)
                receiver_port = receiver.getsockname()[1]
                client_args, client_id = identities[0]
                server_args, server_id = identities[1]
                server = [executable, "--server", "127.0.0.1", str(server_port),
                          "--udp-forward", "127.0.0.1:" + str(receiver_port),
                          "--peer-ed", client_id["ed_pk"], "--peer-mldsa", client_id["mldsa_pk"],
                          *server_args]
                client = [executable, "--client", "127.0.0.1", str(server_port),
                          "--udp-listen", "127.0.0.1:" + str(client_port),
                          "--peer-ed", server_id["ed_pk"], "--peer-mldsa", server_id["mldsa_pk"],
                          *client_args, *tpm]
                for command in (server, client):
                    log = tempfile.TemporaryFile()
                    logs.append(log)
                    processes.append(subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=log))
                payload = b"TPM anchor handshake and data"
                deadline = time.monotonic() + 30
                while True:
                    if any(proc.poll() is not None for proc in processes):
                        raise RuntimeError("tunnel exited during handshake")
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                        sender.sendto(payload, ("127.0.0.1", client_port))
                    try:
                        received, _ = receiver.recvfrom(1024)
                        if received == payload:
                            break
                    except socket.timeout:
                        if time.monotonic() > deadline:
                            raise RuntimeError("handshake/data timed out")
            for proc in processes:
                proc.terminate()
                proc.wait(timeout=10)
            processes.clear()
            after = counter()
            if after <= before:
                raise AssertionError((before, after))
            store.write_bytes(snapshot)
            rollback = subprocess.run(client, capture_output=True, text=True, timeout=30)
            if rollback.returncode == 0 or "cannot open TPM monotonic store" not in rollback.stderr:
                raise AssertionError(("file rollback was not rejected", rollback.stderr))
            print(f"swtpm counter {before} -> {after}; file rollback and ordinary NV rejected")
        except Exception:
            for log in logs:
                log.seek(0)
                sys.stderr.buffer.write(log.read())
            raise
        finally:
            for proc in processes:
                proc.terminate()
                proc.wait(timeout=10)
            for log in logs:
                log.close()
            emulator.terminate()
            emulator.wait(timeout=10)


if __name__ == "__main__":
    main(sys.argv[1])
