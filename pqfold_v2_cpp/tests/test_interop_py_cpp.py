import heapq
import random
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pqfold_v2 import framing, handshake, primitives
from pqfold_v2.deep_manager import DeepManager
from pqfold_v2.oqs_backend import OqsBackend
from pqfold_v2.session import DeepNotConfirmed, NodeConfig, PQFoldNode


DRIVER = sys.argv.pop(1)
PY_ADDR = b"python"
CPP_ADDR = b"cpp"
PY_ID = b"P"
CPP_ID = b"C"
FAST = 1
STRICT = 2
ROAM = 16
FORK_LOCKED = 7
REJECTED = 2
BUFFERED = 6
NO_BINDING = 0xFFFFFFFF


def hx(value):
    return value.hex() if value else "-"


class Driver:
    def __init__(self):
        self.proc = subprocess.Popen(
            [DRIVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True, encoding="ascii", bufsize=1
        )

    def call(self, command):
        self.proc.stdin.write(command + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline().strip()
        if not line:
            raise RuntimeError(f"driver exited: {self.proc.poll()} while handling {command.split()[0]}")
        return line.split()

    def ok(self, command):
        response = self.call(command)
        if response != ["OK"]:
            raise AssertionError((command.split()[0], response))

    def info(self):
        fields = self.call("INFO")
        if len(fields) != 9 or fields[0] != "INFO":
            raise AssertionError(fields)
        return tuple(map(int, fields[1:]))

    def tx(self, now):
        response = self.call(f"TX {now}")
        if response == ["NO_DATA"]:
            return None
        if len(response) != 2 or response[0] != "CELL":
            raise AssertionError(("TX", response))
        cell = bytes.fromhex(response[1])
        if len(cell) != 576:
            raise AssertionError("wrong cell size")
        return cell

    def tx_to(self, now):
        response = self.call(f"TX_TO {now}")
        if response == ["NO_DATA"]:
            return None
        if len(response) != 3 or response[0] != "CELL":
            raise AssertionError(("TX_TO", response))
        return bytes.fromhex(response[1]), bytes.fromhex(response[2])

    def rx(self, cell, now, addr=PY_ADDR):
        response = self.call(f"RX {cell.hex()} {addr.hex()} {now}")
        if len(response) != 2 or response[0] != "STATUS":
            raise AssertionError(("RX", response))
        return int(response[1])

    def send(self, data, now):
        self.ok(f"SEND {hx(data)} {now}")

    def recv(self):
        response = self.call("RECV 65536")
        if response == ["NO_DATA"]:
            return b""
        if len(response) != 2 or response[0] != "OK":
            raise AssertionError(("RECV", response))
        return bytes.fromhex(response[1]) if response[1] != "-" else b""

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.write("QUIT\n")
            self.proc.stdin.flush()
            self.proc.stdin.close()
            status = self.proc.wait(timeout=10)
        else:
            status = self.proc.returncode
        self.proc.stdout.close()
        if status != 0:
            raise RuntimeError(f"driver exit status {status}")


class Link:
    def __init__(self, backend, python_initiator, mode, *, driver, loss=0.0, seed=12345,
                 cpp_fold=0, cpp_deep=4, roaming=False):
        self.driver = driver
        self.now = 60000
        self.rng = random.Random(seed)
        self.loss = loss
        self.queue = []
        self.serial = 0
        self.sent = 0
        self.dropped = 0
        self.reordered = 0
        self.rejections = 0
        self.last_delivered = {"cpp": 0, "python": 0}
        self.delays = []
        self.hello_retries = 0
        self.offers = []
        self.cts = []
        self.selected = []
        cpp_role = 2 if python_initiator else 1
        flags = FAST if mode == "FAST_START_1RTT" else STRICT
        if roaming:
            flags |= ROAM
        response = self.driver.call(f"CREATE {cpp_role} {flags:x} {CPP_ID.hex()} {cpp_deep} 16 {cpp_fold}")
        if len(response) != 3 or response[0] != "OK":
            raise AssertionError(("CREATE", response))
        cpp_ed, cpp_mldsa = bytes.fromhex(response[1]), bytes.fromhex(response[2])
        seed_bytes = bytes(range(32))
        py_pk, py_sk = backend.mldsa_keypair()
        identity = handshake.Identity(PY_ID, CPP_ID, seed_bytes, py_sk, cpp_ed, cpp_mldsa)
        self.driver.ok(f"TRUST {PY_ID.hex()} {primitives.ed25519_public(seed_bytes).hex()} {py_pk.hex()}")
        role = "initiator" if python_initiator else "responder"
        self.py = PQFoldNode(NodeConfig(identity, role, mode, bytes([17]) * 32,
                                        allow_roaming=roaming), backend)
        self.roaming = roaming
        self.python_initiator = python_initiator
        receive_offer = self.py.deep.receive_offer
        receive_ct = self.py.deep.receive_ct
        consume = self.py.deep.consume_selected

        def watch_offer(payload):
            result = receive_offer(payload)
            self.offers.append(int.from_bytes(payload[:4], "big"))
            return result

        def watch_ct(payload):
            result = receive_ct(payload)
            self.cts.append(int.from_bytes(payload[:4], "big"))
            return result

        def watch_consume(local, remote):
            result = consume(local, remote)
            if result is not None:
                self.selected.append(result)
            return result

        self.py.deep.receive_offer = watch_offer
        self.py.deep.receive_ct = watch_ct
        self.py.deep.consume_selected = watch_consume
        if python_initiator:
            self.py.connect(CPP_ADDR, self.now)
        else:
            self.driver.ok(f"CONNECT {PY_ADDR.hex()} {self.now}")

    def enqueue(self, target, cell):
        if len(cell) != 576:
            raise AssertionError("not a 576-byte cell")
        if cell[0] == 0x20 and cell[11] == 1:
            self.hello_retries += 1
        self.sent += 1
        if self.loss and self.rng.random() < self.loss:
            self.dropped += 1
            return
        delay = self.rng.randint(1, 8) if self.loss else 0
        if self.loss:
            self.delays.append(delay)
        self.serial += 1
        heapq.heappush(self.queue, (self.now + delay, self.serial, target, cell))

    def deliver(self):
        while self.queue and self.queue[0][0] <= self.now:
            _, serial, target, cell = heapq.heappop(self.queue)
            if serial < self.last_delivered[target]:
                self.reordered += 1
            self.last_delivered[target] = max(serial, self.last_delivered[target])
            if target == "cpp":
                status = self.driver.rx(cell, self.now)
                self.rejections += status == REJECTED
                if status == FORK_LOCKED:
                    raise AssertionError("C++ falsely fork locked")
            else:
                status = self.py.rx_cell(cell, CPP_ADDR, self.now)
                self.rejections += status == "REJECTED"
                if status == "FORK_LOCKED":
                    raise AssertionError("Python falsely fork locked")

    def step(self):
        self.deliver()
        cell = self.py.tx_cell(self.now)
        if cell is not None:
            self.enqueue("cpp", cell)
        if self.roaming:
            outgoing = self.driver.tx_to(self.now)
            cell = None if outgoing is None else outgoing[0]
        else:
            cell = self.driver.tx(self.now)
        if cell is not None:
            self.enqueue("python", cell)
        self.deliver()
        self.now += 1

    def until(self, condition, description, budget=9000):
        end = self.now + budget
        while self.now < end:
            if condition():
                return
            self.step()
        raise AssertionError(f"{description}: Python={self.py.info()}, C++={self.driver.info()}")

    def handshake(self):
        self.until(lambda: self.py.state == "ACTIVE" and self.driver.info()[0] == 1, "INIT")
        if not self.hello_retries:
            raise AssertionError("cookie retry not observed")

    def fold(self, generation):
        self.py.trigger_fold(self.now)
        self.until(lambda: self.py.info()["generation"] == generation and self.driver.info()[1] == generation,
                   f"fold {generation}")

    def exchange(self, py_data, cpp_data):
        self.py.send(py_data, self.now)
        self.driver.send(cpp_data, self.now)
        got_cpp = bytearray()
        got_py = bytearray()

        def received():
            got_cpp.extend(self.driver.recv())
            got_py.extend(self.py.recv())
            if len(got_cpp) > len(py_data) or len(got_py) > len(cpp_data):
                raise AssertionError("duplicate application delivery")
            return len(got_cpp) == len(py_data) and len(got_py) == len(cpp_data)

        self.until(received, "application exchange")
        if bytes(got_cpp) != py_data or bytes(got_py) != cpp_data:
            raise AssertionError("application data mismatch")

    def deep_ready(self, deep_id):
        self.until(lambda: self.py.deep.local_binding() == deep_id, "DeepKEM confirmation")


class Interoperability(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.backend = OqsBackend()

    def test_deep_policy_boundaries(self):
        for interval, maximum in ((0, 1), (1, 0), (2, 1)):
            with self.assertRaises(ValueError):
                DeepManager(self.backend, "initiator", interval, maximum)
        deep = DeepManager(self.backend, "initiator", 1, 2)
        deep.commit_consumed(NO_BINDING, NO_BINDING, None)
        self.assertFalse(deep.deep_overdue)
        deep.commit_consumed(NO_BINDING, NO_BINDING, None)
        self.assertTrue(deep.deep_overdue)
        deep.commit_consumed(NO_BINDING, NO_BINDING, None)
        self.assertTrue(deep.deep_overdue)
        defaults = DeepManager(self.backend, "initiator", 4, 16)
        for epoch in range(1, 18):
            defaults.commit_consumed(NO_BINDING, NO_BINDING, None)
            self.assertEqual(defaults.offer_due, epoch >= 4)
            self.assertEqual(defaults.deep_overdue, epoch >= 16)

    def test_deep_extra_entropy_failure(self):
        for value in (b"", b"x" * 4097, None):
            deep = DeepManager(self.backend, "initiator", 1, 2, lambda: value)
            with self.assertRaises(primitives.EntropyError):
                deep.create_offer()
            self.assertEqual(deep.next_id, 1)

    @classmethod
    def tearDownClass(cls):
        cls.backend.close()

    def make_link(self, *args, **kwargs):
        driver = Driver()
        self.addCleanup(driver.close)
        return Link(self.backend, *args, driver=driver, **kwargs)

    def test_path_roaming_python_cpp(self):
        link = self.make_link(True, "STRICT_WAIT_ACK", roaming=True)
        link.handshake()
        for _ in range(40):
            link.step()
        new_addr = b"python-new"
        link.py.send(b"roaming payload", link.now)
        for _ in range(1000):
            outgoing = link.py.tx_cell_with_dst(link.now)
            if outgoing is not None:
                status = link.driver.rx(outgoing[0], link.now, new_addr)
                self.assertNotEqual(status, FORK_LOCKED)
                if link.driver.recv() == b"roaming payload":
                    break
            link.now += 1
        else:
            self.fail("roaming payload not delivered")
        challenge_seen = response_sent = False
        for _ in range(3000):
            outgoing = link.driver.tx_to(link.now)
            if outgoing is not None:
                cell, dst = outgoing
                self.assertIn(dst, (PY_ADDR, new_addr))
                if dst == new_addr:
                    decoded = framing.open_cell(link.py.epoch.rx_key, cell, link.py.h0, CPP_ID, PY_ID)
                    if decoded["kind"] == 4:
                        challenge_seen = True
                    if (response_sent and decoded["kind"] == 1 and
                            decoded["app_payload"] == b"validated"):
                        return
                    self.assertNotEqual(link.py.rx_cell(cell, CPP_ADDR, link.now), "REJECTED")
            outgoing = link.py.tx_cell_with_dst(link.now)
            if outgoing is not None:
                self.assertEqual(outgoing[1], CPP_ADDR)
                decoded = framing.open_cell(link.py.epoch.tx_key, outgoing[0], link.py.h0, PY_ID, CPP_ID)
                self.assertNotEqual(link.driver.rx(outgoing[0], link.now, new_addr), FORK_LOCKED)
                if challenge_seen and decoded["kind"] == 5 and not response_sent:
                    response_sent = True
                    link.driver.send(b"validated", link.now)
            link.now += 1
        self.fail("validated data did not use the new path")

    def test_path_roaming_cpp_python(self):
        link = self.make_link(False, "STRICT_WAIT_ACK", roaming=True)
        link.handshake()
        for _ in range(40):
            link.step()
        new_addr = b"cpp-new"
        link.driver.send(b"roaming payload", link.now)
        for _ in range(1000):
            outgoing = link.driver.tx_to(link.now)
            if outgoing is not None:
                self.assertNotEqual(link.py.rx_cell(outgoing[0], new_addr, link.now), "FORK_LOCKED")
                if link.py.recv() == b"roaming payload":
                    break
            link.now += 1
        else:
            self.fail("roaming payload not delivered")
        self.assertEqual(link.py.peer_addr, CPP_ADDR)
        for _ in range(3000):
            outgoing = link.py.tx_cell_with_dst(link.now)
            if outgoing is not None:
                cell, dst = outgoing
                self.assertIn(dst, (CPP_ADDR, new_addr))
                if dst == new_addr:
                    self.assertNotEqual(link.driver.rx(cell, link.now, PY_ADDR), FORK_LOCKED)
            outgoing = link.driver.tx_to(link.now)
            if outgoing is not None:
                self.assertNotEqual(link.py.rx_cell(outgoing[0], new_addr, link.now), "FORK_LOCKED")
            if link.py.peer_addr == new_addr:
                link.py.send(b"validated", link.now)
                for _ in range(1000):
                    outgoing = link.py.tx_cell_with_dst(link.now)
                    if outgoing is not None:
                        cell, dst = outgoing
                        self.assertEqual(dst, new_addr)
                        decoded = framing.open_cell(link.py.epoch.tx_key, cell, link.py.h0, PY_ID, CPP_ID)
                        if decoded["kind"] == 1 and decoded["app_payload"] == b"validated":
                            return
                    link.now += 1
                self.fail("validated data did not use the new path")
            link.now += 1
        self.fail("C++ to Python path validation failed")

    def test_legacy_suite_rejected(self):
        hinit = handshake._hinit
        frame = primitives.frame
        legacy_calls = []

        def legacy_hinit(*args):
            legacy_calls.append(True)
            def legacy_frame(*fields):
                return frame(*(b"HQC-5-161cd4f" if value == b"HQC-5-v5.1" else value
                               for value in fields))
            with patch.object(primitives, "frame", side_effect=legacy_frame):
                return hinit(*args)

        with patch.object(handshake, "_hinit", side_effect=legacy_hinit):
            link = self.make_link(True, "STRICT_WAIT_ACK")
            rejected_after_hinit = False
            for _ in range(3000):
                before = link.rejections
                link.step()
                if legacy_calls and link.rejections > before:
                    rejected_after_hinit = True
                    break
            self.assertTrue(legacy_calls)
            self.assertTrue(rejected_after_hinit)
            self.assertNotEqual(link.py.state, "ACTIVE")
            self.assertNotEqual(link.driver.info()[0], 1)

    def test_python_initiator_fast_early_and_deep(self):
        link = self.make_link(True, "FAST_START_1RTT")
        early = b"early-before-confirm"
        queued = False
        buffered = False
        for _ in range(4000):
            if link.py.epoch is not None and not queued:
                link.py.send(early, link.now)
                queued = True
            cell = link.py.tx_cell(link.now)
            if cell:
                if cell[0] == 0x20:
                    link.enqueue("cpp", cell)
                elif cell[0] == 0x22:
                    buffered = link.driver.rx(cell, link.now) == BUFFERED
            cell = link.driver.tx(link.now)
            if cell:
                link.enqueue("python", cell)
            link.deliver()
            link.now += 1
            if buffered:
                break
        self.assertTrue(queued and buffered)
        self.assertEqual(link.driver.info()[7], 1)
        self.assertEqual(link.driver.recv(), b"")
        link.handshake()
        self.assertEqual(link.driver.recv(), early)
        link.exchange(b"python-g0", b"cpp-g0")
        self.assertFalse(link.py.info()["hs_a_cached"])
        self.assertEqual(link.driver.info()[5], 0)
        link.fold(1)
        self.assertEqual(link.py.start_deep_offer(link.now), 1)
        link.deep_ready(1)
        self.assertIn(1, link.cts)
        link.fold(2)
        self.assertIn(1, link.selected)
        link.exchange(b"python-g2", b"cpp-g2")

    def test_cpp_initiator_strict_auto_fold_and_deep(self):
        link = self.make_link(False, "STRICT_WAIT_ACK", cpp_fold=1, cpp_deep=1)
        link.handshake()
        link.py.send(b"python-g0", link.now)
        link.driver.send(b"cpp-g0", link.now)
        data, reverse = bytearray(), bytearray()

        def received_and_folded():
            data.extend(link.py.recv())
            reverse.extend(link.driver.recv())
            if len(data) > 6 or len(reverse) > 9:
                raise AssertionError("duplicate g0 application data")
            return (data == b"cpp-g0" and reverse == b"python-g0" and link.py.info()["generation"] == 1
                    and link.driver.info()[1] == 1)

        link.until(received_and_folded, "automatic fold")
        link.until(lambda: 1 in link.offers, "C++ DeepOffer")

        def cpp_deep_confirmed():
            try:
                return link.py.deep.selected(NO_BINDING, 1) is not None
            except DeepNotConfirmed:
                return False

        link.until(cpp_deep_confirmed, "C++ DeepKEM confirmation")
        link.fold(2)
        self.assertIn(1, link.selected)
        link.exchange(b"python-g2", b"cpp-g2")

    def test_loss_and_reordering(self):
        link = self.make_link(True, "FAST_START_1RTT", loss=0.2, seed=44021)
        link.handshake()
        link.exchange(b"loss-python-g0", b"loss-cpp-g0")
        link.fold(1)
        self.assertEqual(link.py.start_deep_offer(link.now), 1)
        link.deep_ready(1)
        self.assertIn(1, link.cts)
        link.fold(2)
        self.assertIn(1, link.selected)
        link.exchange(b"loss-python-g2", b"loss-cpp-g2")
        for _ in range(300):
            link.step()
        self.assertEqual(link.py.recv(), b"")
        self.assertEqual(link.driver.recv(), b"")
        self.assertGreater(link.dropped, 0)
        self.assertGreater(link.reordered, 0)
        self.assertTrue(all(1 <= delay <= 8 for delay in link.delays))

    def test_python_replies_to_duplicate_pure_ack(self):
        link = self.make_link(True, "STRICT_WAIT_ACK")
        link.handshake()
        for _ in range(100):
            link.step()
        link.py.send(b"probe", link.now)
        for _ in range(20):
            cell = link.py.tx_cell(link.now)
            if cell is None:
                link.now += 1
                continue
            inner = framing.open_cell(link.py.epoch.tx_key, cell, link.py.h0, PY_ID, CPP_ID)
            status = link.driver.rx(cell, link.now)
            self.assertNotEqual(status, FORK_LOCKED)
            if inner["kind"] == 1 and inner["app_payload"] == b"probe":
                self.assertEqual(status, 0)
                break
        else:
            self.fail("Python application cell missing")
        link.now += 20
        ack = link.driver.tx(link.now)
        self.assertIsNotNone(ack)
        inner = framing.open_cell(link.py.epoch.rx_key, ack, link.py.h0, CPP_ID, PY_ID)
        self.assertEqual((inner["kind"], inner["app_payload"]), (1, b""))
        self.assertEqual(link.py.rx_cell(ack, CPP_ADDR, link.now), "NEW_ACCEPT")
        response = link.py.tx_cell(link.now)
        self.assertIsNotNone(response)
        self.assertEqual(link.driver.rx(response, link.now), 0)
        self.assertEqual(link.py.rx_cell(ack, CPP_ADDR, link.now), "DUPLICATE")
        self.assertEqual(link.py.tx_cell(link.now), response)
        link.now += 24
        self.assertEqual(link.py.rx_cell(ack, CPP_ADDR, link.now), "DUPLICATE")
        self.assertIsNone(link.py.tx_cell(link.now))
        link.now += 1
        self.assertEqual(link.py.rx_cell(ack, CPP_ADDR, link.now), "DUPLICATE")
        self.assertEqual(link.py.tx_cell(link.now), response)

    def test_c0_fec_python_to_cpp(self):
        link = self.make_link(True, "STRICT_WAIT_ACK")
        link.handshake()
        for _ in range(100):
            link.step()
        link.py.epoch.c0_loss.p_hat = 0.25
        payload = bytes(range(251)) * 15 + b"tail"
        base = link.py.epoch.tx_seq + 1
        link.py.send(payload, link.now)
        seen = set()
        parity = 0
        for _ in range(40):
            cell = link.py.tx_cell(link.now)
            if cell is None:
                break
            inner = framing.open_cell(link.py.epoch.tx_key, cell, link.py.h0, PY_ID, CPP_ID)
            if inner["kind"] == 1 and base <= inner["c0_seq"] < base + 9:
                index = inner["c0_seq"] - base
                self.assertNotIn(index, seen, "C0 retransmission before FEC recovery")
                seen.add(index)
                self.assertTrue(inner["c0_fec"])
                if index in (1, 4, 8):
                    continue
            elif inner["kind"] == 6:
                parity += 1
            status = link.driver.rx(cell, link.now)
            self.assertIn(status, (0, 3) if inner["kind"] == 1 and
                          inner["c0_seq"] < base else (0,), (inner, status))
        self.assertEqual(seen, set(range(9)))
        self.assertGreaterEqual(parity, 3)
        self.assertEqual(link.driver.recv(), payload)

    def test_c0_fec_cpp_to_python(self):
        link = self.make_link(True, "STRICT_WAIT_ACK")
        link.handshake()
        for _ in range(100):
            link.step()
        training = bytes(3 * 452)
        link.driver.send(training, link.now)
        initial = []
        for _ in range(20):
            cell = link.driver.tx(link.now)
            if cell is None:
                continue
            inner = framing.open_cell(link.py.epoch.rx_key, cell, link.py.h0, CPP_ID, PY_ID)
            if inner["kind"] == 1 and inner["app_payload"]:
                initial.append(cell)
                if len(initial) == 3:
                    break
            else:
                self.assertNotEqual(link.py.rx_cell(cell, CPP_ADDR, link.now), "FORK_LOCKED")
        self.assertEqual(len(initial), 3)
        for cell in initial[1:]:
            self.assertEqual(link.py.rx_cell(cell, CPP_ADDR, link.now), "NEW_ACCEPT")
        ack = link.py.tx_cell(link.now)
        self.assertIsNotNone(ack)
        self.assertEqual(link.driver.rx(ack, link.now), 0)
        for _ in range(10):
            cell = link.driver.tx(link.now)
            if cell == initial[0]:
                self.assertEqual(link.py.rx_cell(cell, CPP_ADDR, link.now), "NEW_ACCEPT")
                break
        else:
            self.fail("C++ loss-estimator training retransmit missing")
        self.assertEqual(link.py.recv(), training)
        payload = bytes(range(251)) * 15 + b"tail"
        base = link.driver.info()[2] + 1
        link.driver.send(payload, link.now)
        seen = set()
        parity = 0
        for _ in range(40):
            cell = link.driver.tx(link.now)
            if cell is None:
                break
            inner = framing.open_cell(link.py.epoch.rx_key, cell, link.py.h0, CPP_ID, PY_ID)
            if inner["kind"] == 1 and base <= inner["c0_seq"] < base + 9:
                index = inner["c0_seq"] - base
                self.assertNotIn(index, seen, "C0 retransmission before FEC recovery")
                seen.add(index)
                self.assertTrue(inner["c0_fec"])
                if index in (1, 4, 8):
                    continue
            elif inner["kind"] == 6:
                parity += 1
            status = link.py.rx_cell(cell, CPP_ADDR, link.now)
            self.assertIn(status, ("NEW_ACCEPT", "DUPLICATE"))
        self.assertEqual(seen, set(range(9)))
        self.assertGreaterEqual(parity, 3)
        self.assertEqual(link.py.recv(), payload)

    def test_python_snapshot_fork(self):
        link = self.make_link(True, "FAST_START_1RTT")
        for _ in range(4000):
            cell = link.py.tx_cell(link.now)
            if cell:
                self.assertNotEqual(link.driver.rx(cell, link.now), FORK_LOCKED)
            if link.driver.info()[0] == 1:
                break
            cell = link.driver.tx(link.now)
            if cell:
                if cell[0] == 0x20 and cell[11] == 1:
                    link.hello_retries += 1
                self.assertNotEqual(link.py.rx_cell(cell, CPP_ADDR, link.now), "FORK_LOCKED")
            link.now += 1
        self.assertEqual(link.driver.info()[0], 1)
        self.assertEqual(link.py.state, "INIT")
        clone = link.py.clone_for_test()
        link.py.send(b"x" * 453, link.now)
        clone.send(b"alternate", link.now)
        peer_ack = link.driver.tx(link.now)
        self.assertIsNotNone(peer_ack)
        self.assertNotEqual(link.py.rx_cell(peer_ack, CPP_ADDR, link.now), "REJECTED")
        self.assertNotEqual(clone.rx_cell(peer_ack, CPP_ADDR, link.now), "REJECTED")
        self.assertEqual(link.py.state, "ACTIVE")
        self.assertEqual(clone.state, "ACTIVE")
        self.assertIsNotNone(link.py.tx_cell(link.now))
        self.assertIsNotNone(clone.tx_cell(link.now))
        first = link.py.tx_cell(link.now)
        second = link.py.tx_cell(link.now)
        alternate = clone.tx_cell(link.now)
        self.assertTrue(first and second and alternate and first != alternate)
        seq = lambda cell: framing.open_cell(link.py.epoch.tx_key, cell, link.py.h0, PY_ID, CPP_ID)["c0_seq"]
        self.assertEqual((seq(first), seq(second), seq(alternate)), (1, 2, 1))
        self.assertEqual(link.driver.rx(second, link.now), 0)
        self.assertEqual(link.driver.rx(alternate, link.now), FORK_LOCKED)
        self.assertEqual(link.driver.info()[0], 2)
        self.assertEqual(link.driver.call(f"SEND 01 {link.now}"), ["ERR", str(FORK_LOCKED)])
        self.assertEqual(link.driver.call(f"TX {link.now}"), ["ERR", str(FORK_LOCKED)])

if __name__ == "__main__":
    unittest.main(verbosity=2)
