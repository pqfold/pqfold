# SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
# SPDX-License-Identifier: AGPL-3.0-or-later

import tempfile
import time
import unittest
import json
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import bench


class BenchStatisticsTests(unittest.TestCase):
    def test_arena_systems_and_loss_profile(self):
        self.assertIn("openssl_pqquic", bench.SYSTEMS)
        self.assertIn("wireguard_tcp", bench.SYSTEMS)
        self.assertEqual(bench.PROFILES["40%"], ["delay", "10ms", "loss", "random", "40%"])

    def test_aggregate_distinguishes_timeouts_and_errors(self):
        records = [
            {"profile": "40%", "system": "wireguard_tcp", "completion": True,
             "status": "PASS", "duration_ms": 10},
            {"profile": "40%", "system": "wireguard_tcp", "completion": False,
             "status": "TIMEOUT", "duration_ms": 90000},
            {"profile": "40%", "system": "wireguard_tcp", "completion": False,
             "status": "ERROR", "duration_ms": 5},
        ]
        result = bench.aggregate(records)["40%"]["wireguard_tcp"]
        self.assertEqual((result["n"], result["completed"], result["timeouts"], result["errors"]),
                         (3, 1, 1, 1))
        self.assertEqual((result["p50_ms"], result["p95_ms"]), (10, 10))

    def test_resilience_summary_excludes_full_logs(self):
        record = {"profile": "30%", "scenario": "roaming", "completion": True,
                  "client": {"stderr": "large log", "roaming": {"new_ip": "172.30.1.3"}},
                  "server": {"stderr": "large log"}}
        result = bench.compact_resilience([record])[0]
        self.assertEqual(result["roaming"]["new_ip"], "172.30.1.3")
        self.assertNotIn("client", result)
        self.assertNotIn("server", result)

    def test_tunnel_command_passes_selected_lease(self):
        config = {"peer": {"ed_pk": "ed", "mldsa_pk": "mldsa"}, "token": "trial",
                  "store_fs": "tmpfs", "fold": 0}
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(bench, "STORE", Path(directory)):
                for lease in (1, 64):
                    command = bench.tunnel_command({**config, "store_lease": lease}, "client")
                    self.assertEqual(command[command.index("--store-lease") + 1], str(lease))

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux inotify")
    def test_store_rename_count_does_not_coalesce(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            fd = bench.watch_store_directory(path)
            try:
                for number in range(10):
                    (path / "counter.tmp").write_text(str(number))
                    os.replace(path / "counter.tmp", path / "counter")
                self.assertEqual(bench.count_store_renames(fd, "counter"), 10)
            finally:
                os.close(fd)

    def test_exact_failure_bound(self):
        self.assertAlmostEqual(bench.failure_upper_bound(0, 30), 1 - 0.05 ** (1 / 30), places=12)
        upper = bench.failure_upper_bound(1, 30)
        self.assertAlmostEqual((1 - upper) ** 30 + 30 * upper * (1 - upper) ** 29, .05, places=12)
        self.assertEqual(bench.failure_upper_bound(30, 30), 1.0)
        with self.assertRaises(ValueError):
            bench.failure_upper_bound(1, 0)

    def test_nearest_rank_percentiles(self):
        self.assertEqual(bench.percentile(list(range(1, 31)), .95), 29)
        self.assertEqual(bench.percentile(list(range(1, 31)), .99), 30)
        self.assertIsNone(bench.percentile([], .95))

    def test_tls_negotiation_fields(self):
        log = ("Protocol version: TLSv1.3\n"
               "Peer signature type: mldsa87\n"
               "Negotiated TLS1.3 group: SecP384r1MLKEM1024\n")
        details = bench.tls_details(log)
        self.assertEqual(details, {
            "tls_protocol": "TLSv1.3", "peer_sig_alg": "mldsa87",
            "negotiated_group": "SecP384r1MLKEM1024",
        })
        self.assertTrue(bench.valid_tls(details))
        self.assertFalse(bench.valid_tls({**details, "peer_sig_alg": "ECDSA"}))
        self.assertFalse(bench.valid_tls({**details, "negotiated_group": "X25519"}))
        self.assertFalse(bench.valid_tls({**details, "tls_protocol": "TLSv1.2"}))
        self.assertEqual(bench.tls_details("Peer signature type: ECDSA\n")["peer_sig_alg"], "ECDSA")
        self.assertIsNone(bench.tls_details("Server Temp Key: X25519\n")["negotiated_group"])

    def test_server_waits_for_orchestrator_confirmation(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "trial.confirmed"
            marker.touch()
            with patch.object(bench, "STORE", Path(directory)):
                bench.wait_for_confirmation("trial", time.monotonic() + 1)
                self.assertFalse(marker.exists())
                with self.assertRaises(TimeoutError):
                    bench.wait_for_confirmation("missing", time.monotonic() - 1)

    def test_filtered_network_matrix_skips_other_controls(self):
        instance = MagicMock()
        instance.records = [{"profile": "30%", "system": "pqfold_f0",
                             "completion": True, "status": "PASS", "duration_ms": 1}]
        instance.resilience = []
        instance.qdiscs = {}
        instance.server = {}
        instance.kernel = "test"
        instance.filesystems = {}
        with tempfile.TemporaryDirectory() as directory:
            output = str(Path(directory) / "ab.jsonl")
            args = ["bench.py", "--runs", "10", "--profiles", "30%", "gemodel",
                    "--systems", "pqfold_f0", "pqfold_f20", "--output", output]
            with patch("sys.argv", args), patch.object(bench.subprocess, "check_output",
                    side_effect=["commit\n", ""]), patch.object(bench, "Bench", return_value=instance), \
                    patch.object(bench, "print_table"):
                self.assertEqual(bench.main(), 0)
        expected = [(profile, system, run_idx)
                    for profile in ("30%", "gemodel") for run_idx in range(1, 11)
                    for system in ("pqfold_f0", "pqfold_f20")]
        self.assertEqual([call.args for call in instance.run_trial.call_args_list], expected)
        instance.worker.assert_not_called()
        instance.exec.assert_not_called()

    def run_main(self, extra, records=()):
        instance = MagicMock()
        instance.records = list(records)
        instance.resilience = []
        instance.qdiscs = {}
        instance.server = {}
        instance.kernel = "test"
        instance.filesystems = {}
        with tempfile.TemporaryDirectory() as directory:
            args = ["bench.py", *extra, "--output", str(Path(directory) / "run.jsonl")]
            with patch("sys.argv", args), patch.object(bench.subprocess, "check_output",
                    side_effect=["commit\n", ""]), patch.object(bench, "Bench", return_value=instance), \
                    patch.object(bench, "print_table"), patch("builtins.print"):
                self.last_rc = bench.main()
        return instance

    def test_evaluator_exit_code_ignores_baseline_failures(self):
        def record(system, completion):
            return {"profile": "30%", "system": system, "completion": completion,
                    "status": "PASS" if completion else "ERROR", "duration_ms": 1}
        self.run_main(["--preset", "evaluator"],
                      [record("wireguard_tcp", False), record("openssl_pqtls", False),
                       record("pqfold_f0", True)])
        self.assertEqual(self.last_rc, 0)
        self.run_main(["--preset", "evaluator"],
                      [record("wireguard_tcp", True), record("pqfold_f0", False)])
        self.assertEqual(self.last_rc, 1)
        self.run_main(["--runs", "1", "--profiles", "30%", "--systems", "wireguard_tcp",
                       "pqfold_f0"], [record("wireguard_tcp", False), record("pqfold_f0", True)])
        self.assertEqual(self.last_rc, 1)

    def test_evaluator_preset_runs_fixed_matrix(self):
        instance = self.run_main(["--preset", "evaluator"])
        expected = [(profile, system, run_idx)
                    for profile in ("30%", "gemodel") for run_idx in range(1, 4)
                    for system in ("openssl_pqtls", "openssl_pqquic", "wireguard_tcp", "pqfold_f0")]
        self.assertEqual([call.args for call in instance.run_trial.call_args_list], expected)
        with patch("sys.argv", ["bench.py", "--preset", "evaluator", "--runs", "5"]), \
                patch("sys.stderr"), self.assertRaises(SystemExit):
            bench.main()

    def test_scenario_rollback_runs_only_rollback(self):
        instance = self.run_main(["--scenario", "rollback"])
        self.assertEqual([call.args for call in instance.run_trial.call_args_list],
                         [("0%", "pqfold_f0", 1, "rollback")])
        instance.worker.assert_not_called()

    def test_summary_markdown_lists_success_latency_overhead(self):
        records = [{"system": "pqfold_f0", "profile": "30%", "completion": True,
                    "duration_ms": 1000, "wire_overhead_ratio": 7.0},
                   {"system": "pqfold_f0", "profile": "30%", "completion": False,
                    "duration_ms": 90000, "wire_overhead_ratio": 2.0}]
        rollback = {"scenario": "rollback", "system": "pqfold_f0", "profile": "0%",
                    "status": "PASS", "store_lease": 1,
                    "client": {"rollback": {"fail_closed": True, "third_transfer": "failed",
                                            "tunnel_exit_status": 1}}}
        table = bench.summary_markdown(records, [rollback])
        self.assertIn("| pqfold_f0 | 30% | 1/2 | 1000 | 7.00x |", table)
        self.assertIn("fail_closed=True; lease=1", table)

    def test_dirty_core_is_rejected_by_default(self):
        with patch("sys.argv", ["bench.py"]), patch.object(
                bench.subprocess, "check_output", side_effect=["commit\n", "src/internal/x.cpp\n"]):
            with self.assertRaisesRegex(RuntimeError, "audited core differs"):
                bench.main()

    def test_dirty_core_hash_change_fails_run(self):
        instance = MagicMock()
        instance.records = [{"profile": "15%", "system": "pqfold_f0",
                             "completion": True, "status": "PASS", "duration_ms": 1}]
        instance.resilience = []
        instance.qdiscs = {}
        instance.server = {}
        instance.kernel = "test"
        instance.filesystems = {}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "ab.jsonl"
            args = ["bench.py", "--allow-dirty-core", "--runs", "1", "--profiles", "15%",
                    "--systems", "pqfold_f0", "--output", str(output)]
            with patch("sys.argv", args), patch.object(
                    bench.subprocess, "check_output", side_effect=["commit\n", "src/internal/x.cpp\n"]), \
                    patch.object(bench, "core_source_hashes", side_effect=[{"x": "old"}, {"x": "new"}]), \
                    patch.object(bench, "Bench", return_value=instance), patch.object(bench, "print_table"):
                with self.assertRaisesRegex(RuntimeError, "changed during benchmark"):
                    bench.main()
            summary = json.loads(output.with_suffix(".summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["audited_core"]["sha256_lf"], {"x": "old"})
            self.assertNotEqual(summary["status"], "completed")
        instance.cleanup.assert_called_once()


if __name__ == "__main__":
    unittest.main()
