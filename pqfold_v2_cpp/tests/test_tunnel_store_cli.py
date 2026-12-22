# SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
# SPDX-License-Identifier: AGPL-3.0-or-later
import subprocess
import sys
import tempfile
import ctypes
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def identity_migration(executable, oqs_path, directory):
    root = Path(directory)
    legacy, output, duplicate, wrapping = (root / name for name in
                                           ("legacy", "identity", "identity2", "wrap"))
    library = ctypes.CDLL(oqs_path)
    library.OQS_SIG_new.argtypes = [ctypes.c_char_p]
    library.OQS_SIG_new.restype = ctypes.c_void_p
    library.OQS_SIG_keypair.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    library.OQS_SIG_keypair.restype = ctypes.c_int
    library.OQS_SIG_free.argtypes = [ctypes.c_void_p]
    sig = library.OQS_SIG_new(b"ML-DSA-87")
    if not sig:
        raise AssertionError("ML-DSA-87 unavailable")
    public = (ctypes.c_ubyte * 2592)()
    private = (ctypes.c_ubyte * 4896)()
    try:
        if library.OQS_SIG_keypair(sig, public, private) != 0:
            raise AssertionError("key generation failed")
        legacy_data = b"PQFKEY01" + bytes(range(32)) + bytes(public) + bytes(private)
        for path, data in ((legacy, legacy_data), (wrapping, bytes(range(32)))):
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as file:
                file.write(data)
        base = [executable, "--migrate-identity", str(legacy), "--wrap-key-file", str(wrapping),
                "--key-file"]
        subprocess.run(base + [str(output)], capture_output=True, check=True)
        subprocess.run(base + [str(duplicate)], capture_output=True, check=True)
        if legacy.read_bytes() != legacy_data:
            raise AssertionError("legacy identity changed")
        def identity(path):
            result = subprocess.run([executable, "--print-identity", "--key-file", str(path),
                                     "--wrap-key-file", str(wrapping)],
                                    capture_output=True, text=True, check=True)
            return dict(line.split("=", 1) for line in result.stdout.splitlines())
        first = identity(output)
        if first != identity(duplicate) or first["mldsa_pk"] != bytes(public).hex():
            raise AssertionError("migrated identity differs")
        if subprocess.run(base + [str(output)], capture_output=True).returncode == 0:
            raise AssertionError("migration overwrote existing identity")
        if subprocess.run([executable, "--print-identity", "--key-file", str(legacy),
                           "--wrap-key-file", str(wrapping)], capture_output=True).returncode == 0:
            raise AssertionError("legacy file accepted without migration")
        legacy.write_bytes(b"bad" + legacy_data[3:])
        if subprocess.run(base + [str(root / "bad-output")], capture_output=True).returncode == 0:
            raise AssertionError("corrupt legacy file accepted")
    finally:
        ctypes.memset(private, 0, ctypes.sizeof(private))
        library.OQS_SIG_free(sig)


def peer_file_cli(executable, directory):
    root = Path(directory)
    peer_file = root / "peer.txt"
    base = [
        executable, "--client", "127.0.0.1", "40001",
        "--tcp-listen", "127.0.0.1:30001",
        "--store", str(root / "missing" / "counter"),
        "--store-key", "00" * 32,
        "--peer-file", str(peer_file),
    ]
    identity = subprocess.run([executable, "--print-identity"], capture_output=True, check=True).stdout

    def run(data, extra=(), accepted=False):
        peer_file.write_bytes(data)
        result = subprocess.run(base + list(extra), capture_output=True, text=True)
        expected = "cannot open monotonic store" if accepted else "pqfold_tunnel:"
        if (result.returncode == 0 or expected not in result.stderr or
                (not accepted and "cannot open monotonic store" in result.stderr)):
            raise AssertionError((extra, result.returncode, result.stderr))

    run(identity, accepted=True)
    run(identity.replace(b"ed_pk=", b"ed25519_pk=") + b"peer_id=server\r\n", accepted=True)
    run(identity.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n").rstrip(b"\n"), accepted=True)
    run(identity, ["--peer-id", "server"], accepted=True)
    run(identity + b"peer_id=server\n", ["--peer-id", "server"])
    run(identity, ["--peer-ed", "00" * 32])
    run(identity + b"ed25519_pk=" + b"00" * 32 + b"\n")
    run(identity + b"peer_id=server\npeer_id=server\n")
    run(identity.replace(b"ed_pk=", b"ed_pk=00", 1))
    run(identity + b"unknown=value\n")
    run(identity.replace(b"mldsa_pk=", b"mldsa_pk=\x00"))
    run(identity.replace(b"mldsa_pk=", b"mldsa_pk=Z", 1))
    run(identity + b"x" * 8193 + b"\n")
    run(identity + b"\n" * 65537)
    run(b"ed_pk=" + b"00" * 32 + b"\n")
    for arg in ("--help", "-h"):
        result = subprocess.run([executable, arg], capture_output=True, text=True)
        if (result.returncode != 0 or "--peer-file" not in result.stdout or
                "--stdio" not in result.stdout or "ProxyCommand" not in result.stdout):
            raise AssertionError((arg, result.returncode, result.stdout, result.stderr))


def stdio_cli(executable, directory):
    root = Path(directory)
    wrap = root / "stdio.wrap"
    with os.fdopen(os.open(wrap, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
        file.write(os.urandom(32))

    def identity(name):
        private = ["--key-file", str(root / (name + ".identity")), "--wrap-key-file", str(wrap)]
        subprocess.run([executable, "--generate-identity", *private], check=True, timeout=10)
        public = root / (name + ".keys")
        public.write_bytes(subprocess.check_output([executable, "--print-identity", *private],
                                                   timeout=10))
        return private, str(public)

    client_key, client_pub = identity("client")
    server_key, server_pub = identity("server")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = str(probe.getsockname()[1])
    client_args = [executable, "--client", "127.0.0.1", port, *client_key,
                   "--peer-file", server_pub, "--stdio"]
    server_args = [executable, "--server", "127.0.0.1", port, *server_key,
                   "--peer-file", client_pub, "--stdio"]
    conflict = subprocess.run(client_args + ["--tcp-listen", "127.0.0.1:22"],
                              capture_output=True, timeout=5)
    if conflict.returncode == 0 or b"invalid or incomplete arguments" not in conflict.stderr:
        raise AssertionError(("conflicting modes", conflict.returncode, conflict.stderr))
    payload = b"\x00\r\n\n\x1a\xff" + bytes(range(256)) * 3
    with ThreadPoolExecutor(max_workers=1) as pool, \
            subprocess.Popen(server_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE) as server, \
            subprocess.Popen(client_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE) as client:
        try:
            client.stdin.write(payload)
            client.stdin.close()
            client.stdin = None
            observed = pool.submit(server.stdout.read)
            if observed.result(timeout=10) != payload:
                raise AssertionError("stdio server stdout did not match binary input")
            # Server stdout is at EOF, but its stdin must still reach the client.
            if client.poll() is not None or server.poll() is not None:
                raise AssertionError("stdio exited before the reverse direction closed")
            reverse = payload[::-1]
            server.stdin.write(reverse)
            server.stdin.close()
            server.stdin = None
            output, client_err = client.communicate(timeout=10)
            _, server_err = server.communicate(timeout=10)
            if (output != reverse or client.returncode != 0 or server.returncode != 0 or
                    client_err or server_err):
                raise AssertionError((client.returncode, server.returncode, client_err, server_err,
                                      output == reverse))
        finally:
            for peer in (client, server):
                if peer.poll() is None:
                    peer.kill()


def main(executable, oqs_path):
    with tempfile.TemporaryDirectory() as directory:
        command = [
            executable, "--client", "127.0.0.1", "40001",
            "--peer-ed", "00" * 32, "--peer-mldsa", "00" * 2592,
            "--tcp-listen", "127.0.0.1:30001",
            "--store", str(Path(directory) / "missing" / "counter"),
            "--store-key", "00" * 32,
        ]
        for value in ("1", "64", "1024"):
            result = subprocess.run(command + ["--store-lease", value], capture_output=True, text=True)
            if result.returncode == 0 or "cannot open monotonic store" not in result.stderr:
                raise AssertionError((value, result.returncode, result.stderr))
        for value in ("0", "1025", "-1", "abc"):
            result = subprocess.run(command + ["--store-lease", value], capture_output=True, text=True)
            if result.returncode == 0 or "invalid or incomplete arguments" not in result.stderr:
                raise AssertionError((value, result.returncode, result.stderr))
        result = subprocess.run(command + ["--store-lease", "1", "--store-lease", "64"],
                                capture_output=True, text=True)
        if result.returncode == 0 or "invalid or incomplete arguments" not in result.stderr:
            raise AssertionError(("duplicate", result.returncode, result.stderr))
        invalid_tpm = [
            ["--tpm-device", "missing"],
            ["--tpm-nv-index", "0x01500020"],
            ["--tpm-device", "missing", "--tpm-nv-index", "0x02000000"],
            ["--tpm-device", "missing", "--tpm-nv-index", "0x01500020", "--tpm-lease", "0"],
            ["--tpm-device", "missing", "--tpm-nv-index", "0x01500020", "--tpm-lease", "1025"],
            ["--tpm-device", "missing", "--tpm-nv-index", "0x01500020", "--store-lease", "1"],
        ]
        for args in invalid_tpm:
            result = subprocess.run(command + args, capture_output=True, text=True)
            if result.returncode == 0 or "invalid or incomplete arguments" not in result.stderr:
                raise AssertionError((args, result.stderr))
        missing = subprocess.run(command + ["--tpm-device", "missing", "--tpm-nv-index", "0x01500020"],
                                 capture_output=True, text=True)
        if missing.returncode == 0 or "cannot open TPM transport" not in missing.stderr:
            raise AssertionError(("TPM fallback", missing.stderr))
        identity_migration(executable, oqs_path, directory)
        peer_file_cli(executable, directory)
        stdio_cli(executable, directory)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
