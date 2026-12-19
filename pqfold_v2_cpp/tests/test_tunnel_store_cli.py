# SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
# SPDX-License-Identifier: AGPL-3.0-or-later
import subprocess
import sys
import tempfile
from pathlib import Path


def main(executable):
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


if __name__ == "__main__":
    main(sys.argv[1])
