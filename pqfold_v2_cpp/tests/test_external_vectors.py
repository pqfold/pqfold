import collections
import hashlib
import json
import subprocess
import sys
from pathlib import Path

suite, executable, root = sys.argv[1:]
root = Path(root)
HASHES = {
    "wycheproof/aes_gcm_siv_test.json": "d96e4f8c0db1a5e3b395907120f9d417d599507e7a08a1f60babff09ae276a8d",
    "wycheproof/x25519_test.json": "35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d",
    "wycheproof/ed25519_test.json": "ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3",
    "acvp/ML-KEM-keyGen-FIPS203/prompt.json": "41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec",
    "acvp/ML-KEM-keyGen-FIPS203/expectedResults.json": "f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f",
    "acvp/ML-KEM-encapDecap-FIPS203/prompt.json": "ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d",
    "acvp/ML-KEM-encapDecap-FIPS203/expectedResults.json": "47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122",
    "acvp/ML-DSA-sigVer-FIPS204/prompt.json": "c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb",
    "acvp/ML-DSA-sigVer-FIPS204/expectedResults.json": "09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013",
    "hqc5_v5_1_kat.rsp": "e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb",
}


def load_bytes(name):
    data = (root / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != HASHES[name]:
        raise RuntimeError(f"SHA-256 mismatch: {name}")
    return data


def load_json(name):
    return json.loads(load_bytes(name))


class Driver:
    def __init__(self):
        self.proc = subprocess.Popen(
            [executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True, encoding="ascii", bufsize=1
        )

    def run(self, op, *args):
        line = " ".join([op] + [arg.lower() if arg else "-" for arg in args])
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        response = self.proc.stdout.readline().strip()
        if not response:
            raise RuntimeError(f"driver terminated during {op}")
        return response.split()

    def close(self):
        self.proc.stdin.close()
        if self.proc.wait() != 0:
            raise RuntimeError("vector driver exited with error")


def require(condition, label):
    if not condition:
        raise AssertionError(label)


def wycheproof(driver):
    comparison_cases = 0
    for size in (16, 32, 64):
        baseline = bytes(range(size))
        require(driver.run("MONO_VERIFY", baseline.hex(), baseline.hex()) == ["equal"],
                f"Monocypher verify{size} equal")
        comparison_cases += 1
        for i in range(size):
            for bit in (0x01, 0x80):
                altered = bytearray(baseline)
                altered[i] ^= bit
                require(driver.run("MONO_VERIFY", baseline.hex(), altered.hex()) == ["different"],
                        f"Monocypher verify{size} mismatch at {i}, bit={bit}")
                comparison_cases += 1
    print(f"Monocypher crypto_verify comparisons: {comparison_cases}/{comparison_cases}")

    aes = load_json("wycheproof/aes_gcm_siv_test.json")
    counts = collections.Counter()
    for group in aes["testGroups"]:
        if group["keySize"] != 256:
            continue
        for case in group["tests"]:
            label = f"AES tcId={case['tcId']}"
            encrypted = case["ct"] + case["tag"]
            result = driver.run("AESD", case["key"], case["iv"], case["aad"], encrypted)
            if case["result"] == "valid":
                require(result == ["ok", case["msg"] or "-"], label + " decrypt")
                sealed = driver.run("AESE", case["key"], case["iv"], case["aad"], case["msg"])
                require(sealed == ["ok", encrypted], label + " encrypt")
            elif case["result"] == "invalid":
                require(result == ["reject"], label + " invalid accepted")
            else:
                raise RuntimeError(label + " unexpected result")
            counts[case["result"]] += 1
    require(sum(counts.values()) == 103, "unexpected AES case count")
    print("Wycheproof AES-256-GCM-SIV:", dict(counts))

    xdh = load_json("wycheproof/x25519_test.json")
    counts = collections.Counter()
    for group in xdh["testGroups"]:
        for case in group["tests"]:
            label = f"X25519 tcId={case['tcId']} flags={case['flags']}"
            result = driver.run("XDH", case["private"], case["public"])
            zero = case["shared"] == "00" * 32
            if zero or case["result"] == "invalid":
                require(result == ["reject"], label + " unsafe shared secret accepted")
            elif case["result"] == "valid":
                require(result == ["ok", case["shared"]], label + " mismatch")
            elif case["result"] == "acceptable":
                require(result in (["reject"], ["ok", case["shared"]]), label + " mismatch")
            else:
                raise RuntimeError(label + " unexpected result")
            counts[(case["result"], result[0])] += 1
    require(sum(counts.values()) == 518, "unexpected X25519 case count")
    print("Wycheproof X25519:", dict(counts))

    ed = load_json("wycheproof/ed25519_test.json")
    counts = collections.Counter()
    small_keys = set()
    mixed_counts = collections.Counter()
    for group in ed["testGroups"]:
        for case in group["tests"]:
            label = f"Ed25519 tcId={case['tcId']} flags={case['flags']}"
            result = driver.run("EDV", group["publicKey"]["pk"], case["msg"], case["sig"])
            if case["result"] == "valid":
                require(result == ["valid"], label + " rejected")
            elif case["result"] == "invalid":
                require(result == ["invalid"], label + " invalid accepted")
            elif case["result"] == "acceptable":
                require(result in (["valid"], ["invalid"]), label + " unexpected response")
                if "SmallOrderPublicKey" in case["flags"]:
                    require(result == ["invalid"], label + " small-order key accepted")
                    small_keys.add(group["publicKey"]["pk"])
            else:
                raise RuntimeError(label + " unexpected result")
            if "MixedOrderPublicKey" in case["flags"]:
                mixed_counts[(case["result"], result[0])] += 1
            counts[(case["result"], result[0])] += 1
    require(sum(counts.values()) == 210, "unexpected Ed25519 case count")
    require(len(small_keys) == 8, "expected eight rejected small-order public keys")
    require(mixed_counts == {("acceptable", "valid"): 21, ("invalid", "invalid"): 1},
            "mixed-order behavior changed")
    print("Wycheproof Ed25519:", dict(counts))
    print("Ed25519 small-order public keys:", len(small_keys), "mixed-order:", dict(mixed_counts))

    seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    public = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    signature = ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                 "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    require(driver.run("EDORDER", public) == ["not-small"], "valid public key classified as small-order")
    for point in sorted(small_keys):
        require(driver.run("EDORDER", point) == ["small"], "small-order point not recognized")
        require(driver.run("EDV", public, "", point + signature[64:]) == ["invalid"],
                "signature with small-order R accepted")
    require(driver.run("EDKEY", seed, "") == ["ok", public, signature],
            "RFC 8032 Ed25519 test 1 key/signature")
    require(driver.run("XPUB", "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            == ["ok", "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"],
            "RFC 7748 X25519 public key")
    print("RFC 8032 Ed25519 key/sign and RFC 7748 X25519 public key: 2/2")


def combiner(driver):
    def rlen(value):
        size = len(value)
        width = max(1, (size.bit_length() + 7) // 8)
        return value + size.to_bytes(width, "big") + bytes([width])

    count = 0
    for domain in (b"PQFOLD_V2_COMB_INIT", b"PQFOLD_V2_COMB_2", b"PQFOLD_V2_COMB_3"):
        for size in (0, 1, 255, 256):
            fields = [bytes([0xa3]) * size, bytes(range(32)), b"\x7f", bytes([0x42]) * 32]
            digest = hashlib.sha3_256(b"\x00\x00\x00\x01" +
                                     b"".join(rlen(x) for x in fields) + rlen(domain)).hexdigest()
            require(driver.run("COMB", *(x.hex() for x in fields), domain.hex()) == ["ok", digest],
                    f"draft combiner {domain!r} length={size}")
            count += 1
        fields = [b"a", bytes([1]) * 32, b"bc", bytes([2]) * 32,
                  b"def", bytes([3]) * 32]
        digest = hashlib.sha3_256(b"\x00\x00\x00\x01" +
                                 b"".join(rlen(x) for x in fields) + rlen(domain)).hexdigest()
        require(driver.run("COMB", *(x.hex() for x in fields), domain.hex()) == ["ok", digest],
                f"draft combiner three components {domain!r}")
        count += 1
    print(f"Draft combiner independent hashlib comparisons: {count}; "
          "protocol fixedInfo/normalization not specified")


def cases(folder):
    prefix = f"acvp/{folder}/"
    prompt = load_json(prefix + "prompt.json")
    expected = load_json(prefix + "expectedResults.json")
    answers = {g["tgId"]: {t["tcId"]: t for t in g["tests"]}
               for g in expected["testGroups"]}
    for group in prompt["testGroups"]:
        for case in group["tests"]:
            yield group, case, answers[group["tgId"]][case["tcId"]]


def acvp(driver):
    counts = collections.Counter()
    for group, case, answer in cases("ML-KEM-keyGen-FIPS203"):
        if group["parameterSet"] != "ML-KEM-1024":
            continue
        result = driver.run("MKKEY", case["d"] + case["z"])
        require(result == ["ok", answer["ek"].lower(), answer["dk"].lower()],
                f"ML-KEM keyGen tcId={case['tcId']}")
        counts["keyGen"] += 1
    for group, case, answer in cases("ML-KEM-encapDecap-FIPS203"):
        if group["parameterSet"] != "ML-KEM-1024":
            continue
        kind = group["function"]
        if kind == "encapsulation":
            result = driver.run("MKENC", case["ek"], case["m"])
            require(result == ["ok", answer["c"].lower(), answer["k"].lower()],
                    f"ML-KEM encaps tcId={case['tcId']}")
        elif kind == "decapsulation":
            result = driver.run("MKDEC", case["dk"], case["c"])
            require(result == ["ok", answer["k"].lower()],
                    f"ML-KEM decaps tcId={case['tcId']}")
        elif kind in ("encapsulationKeyCheck", "decapsulationKeyCheck"):
            result = driver.run("MKPK" if kind == "encapsulationKeyCheck" else "MKSK",
                                case["ek" if kind == "encapsulationKeyCheck" else "dk"])
            expected = "valid" if answer["testPassed"] else "invalid"
            require(result == [expected], f"ML-KEM {kind} tcId={case['tcId']}")
        else:
            raise RuntimeError(f"unrecognized ML-KEM ACVP function: {kind}")
        counts[kind] += 1
    require(counts == {"keyGen": 25, "encapsulation": 25, "decapsulation": 10,
                       "decapsulationKeyCheck": 10, "encapsulationKeyCheck": 10},
            "unexpected ML-KEM ACVP coverage")
    print("ACVP ML-KEM-1024:", dict(counts))

    counts = collections.Counter()
    for group, case, answer in cases("ML-DSA-sigVer-FIPS204"):
        if group["parameterSet"] != "ML-DSA-87":
            continue
        if group["signatureInterface"] != "external" or group["preHash"] != "pure":
            counts["unsupported_interface"] += 1
            continue
        result = driver.run("DSAV", case["pk"], case["message"],
                            case["context"], case["signature"])
        expected = "valid" if answer["testPassed"] else "invalid"
        require(result == [expected], f"ML-DSA SigVer tcId={case['tcId']}")
        counts[expected] += 1
    require(counts == {"valid": 3, "invalid": 12, "unsupported_interface": 45},
            "unexpected ML-DSA ACVP coverage")
    print("ACVP ML-DSA-87 SigVer:", dict(counts))
    require(driver.run("PQSMOKE") == ["ok"], "PQ wrapper operational smoke tests")
    print("PQ keypair/encapsulation/sign smoke checks passed (not external validation)")


def hqc(driver):
    entries, current = [], {}
    for line in load_bytes("hqc5_v5_1_kat.rsp").decode("ascii").splitlines():
        if " = " not in line:
            continue
        key, value = line.split(" = ", 1)
        if key == "count" and current:
            entries.append(current)
            current = {}
        current[key] = value
    if current:
        entries.append(current)
    require(len(entries) == 100, "unexpected HQC vector count")
    for entry in entries:
        result = driver.run("HQDEC", entry["sk"], entry["ct"])
        require(result == ["ok", entry["ss"].lower(), "wiped"],
                f"HQC decaps count={entry['count']}")
        corrupted = bytearray.fromhex(entry["ct"])
        corrupted[0] ^= 1
        bad = driver.run("HQDEC", entry["sk"], corrupted.hex())
        require(len(bad) == 3 and bad[0] == "ok" and bad[1] != entry["ss"].lower()
                and bad[2] == "wiped", f"HQC rejection count={entry['count']}")
    require(driver.run("HQFAIL", entries[0]["sk"], "00") == ["ok"],
            "HQC invalid ciphertext length must wipe secret key")
    require(driver.run("HQFAIL", "01" * 7333, entries[0]["ct"]) == ["ok"],
            "HQC legacy secret key length must be rejected and wiped")
    print("HQC-5 v5.1: 100 external KATs, 100 implicit rejections, 202 wipes")


driver = Driver()
try:
    {"wycheproof": wycheproof, "acvp": acvp, "hqc": hqc,
     "combiner": combiner}[suite](driver)
finally:
    driver.close()
