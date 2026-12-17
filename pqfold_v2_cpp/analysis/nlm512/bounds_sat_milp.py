#!/usr/bin/env python3
"""Reproduce exact local NLM-512 checks without overstating global bounds."""

import argparse
import math
import random
import struct
import subprocess
import sys
import time

import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp

try:
    import z3
except ImportError:
    z3 = None


MASK = (1 << 64) - 1
ROUND_CONSTANTS = (
    0xFED63415008A9BBC, 0xB9C25C2BE6217F97,
    0xEFB921E7583F5372, 0x39D81F1BE4D0DE36,
    0x9A05DD56E67D1F59, 0x323A2523F601F433,
    0xCE8FC84D8270388D, 0xE1AFACDE00F353E7,
    0x0560D1D97DEDD464, 0x06C4412BCE7E221F,
    0x0FC49C2EAC185F1F, 0xBD209543398E27D7,
)
RHO = (19, 28, 37, 51)
SIGMA = (0, 3, 6, 1, 4, 7, 2, 5)
TAU = (7, 13, 23, 31, 41, 47, 53, 59)
MULTIPLIER = 0x9E3779B97F4A7C15


def rotl64(value, amount):
    value &= MASK
    return ((value << amount) | (value >> (64 - amount))) & MASK


def one_round(state, round_index):
    state[0] ^= ROUND_CONSTANTS[round_index]
    for i in range(4):
        state[i] = (state[i] + state[i + 4]) & MASK
        state[i + 4] = rotl64(state[i + 4] ^ state[i], RHO[i])

    before_chi = state[:]
    for i in range(8):
        base, n = (0, 5) if i < 5 else (5, 3)
        j = i - base
        x0 = before_chi[base + j]
        x1 = before_chi[base + (j + 1) % n]
        x2 = before_chi[base + (j + 2) % n]
        state[i] = (x0 ^ ((~x1 & MASK) & x2)) & MASK

    before_permutation = state[:]
    for i in range(8):
        state[i] = rotl64(
            (before_permutation[SIGMA[i]] * MULTIPLIER) & MASK, TAU[i]
        )


def permute(state, rounds):
    if not 0 <= rounds <= len(ROUND_CONSTANTS):
        raise ValueError("round count must be between 0 and 12")
    result = list(state)
    for round_index in range(rounds):
        one_round(result, round_index)
    return result


def reference_state():
    return [
        (0x0123456789ABCDEF * (i + 1) + i * MULTIPLIER) & MASK
        for i in range(8)
    ]


def check_cpp_reference(reference_bin, stream_bin):
    if not reference_bin or not stream_bin:
        raise RuntimeError("C++ vector and stream binaries are required")

    lines = subprocess.run(
        [reference_bin], check=True, capture_output=True, text=True
    ).stdout.splitlines()
    expected_rounds = (1, 2, 12)
    if len(lines) != len(expected_rounds):
        raise RuntimeError("C++ reference helper returned an unexpected line count")
    initial = reference_state()
    for line, rounds in zip(lines, expected_rounds):
        parts = line.split()
        if int(parts[0]) != rounds:
            raise RuntimeError("C++ reference helper returned rounds out of order")
        cpp_state = [int(value, 16) for value in parts[1:]]
        if cpp_state != permute(initial, rounds):
            raise RuntimeError("Python round model differs from C++ at %d rounds" % rounds)
    print("C++/Python permutation vectors: 1, 2, 12 rounds PASS")

    blocks = 64
    stream = subprocess.run(
        [stream_bin, str(blocks)], check=True, capture_output=True
    ).stdout
    expected = bytearray()
    for counter in range(blocks):
        state = permute([0, 0, 0, 0, 0, 0, 0, counter], 12)
        for word in state:
            expected.extend(struct.pack(">Q", word))
    if stream != expected:
        raise RuntimeError("Python stream differs from the C++ nlm512_stream binary")
    print("C++/Python nlm512_stream: %d blocks (%d bytes) PASS" % (blocks, len(stream)))


def chi_box(n):
    size = 1 << n
    outputs = []
    for value in range(size):
        out = 0
        for bit in range(n):
            x0 = (value >> bit) & 1
            x1 = (value >> ((bit + 1) % n)) & 1
            x2 = (value >> ((bit + 2) % n)) & 1
            out |= (x0 ^ ((x1 ^ 1) & x2)) << bit
        outputs.append(out)

    ddt_max = 0
    for dx in range(1, size):
        counts = [0] * size
        for value in range(size):
            counts[outputs[value] ^ outputs[value ^ dx]] += 1
        ddt_max = max(ddt_max, max(counts))

    walsh_max = 0
    for input_mask in range(1, size):
        for output_mask in range(1, size):
            total = 0
            for value, out in enumerate(outputs):
                parity = ((value & input_mask).bit_count()
                          ^ (out & output_mask).bit_count()) & 1
                total += 1 if parity == 0 else -1
            walsh_max = max(walsh_max, abs(total))

    degrees = []
    for output_bit in range(n):
        coefficients = [(outputs[x] >> output_bit) & 1 for x in range(size)]
        for bit in range(n):
            for mask in range(size):
                if mask & (1 << bit):
                    coefficients[mask] ^= coefficients[mask ^ (1 << bit)]
        degrees.append(max(
            (mask.bit_count() for mask, coefficient in enumerate(coefficients)
             if coefficient),
            default=0,
        ))

    transitions = []
    for dx in range(1, size):
        counts = [0] * size
        for value in range(size):
            counts[outputs[value] ^ outputs[value ^ dx]] += 1
        for dy, count in enumerate(counts):
            if count:
                transitions.append((dx, dy))
    objective = np.array([dy.bit_count() for _, dy in transitions], dtype=float)
    constraint = LinearConstraint(
        np.ones((1, len(transitions)), dtype=float), np.array([1.0]), np.array([1.0])
    )
    solved = milp(
        objective,
        integrality=np.ones(len(transitions), dtype=int),
        bounds=Bounds(np.zeros(len(transitions)), np.ones(len(transitions))),
        constraints=constraint,
        options={"time_limit": 30},
    )
    if not solved.success:
        raise RuntimeError("local chi MILP failed: " + solved.message)

    return {
        "n": n,
        "bijective": len(set(outputs)) == size,
        "ddt_max": ddt_max,
        "p_max": ddt_max / size,
        "walsh_max": walsh_max,
        "correlation_max": walsh_max / size,
        "degree": max(degrees),
        "degree_by_output": degrees,
        "milp_min_output_weight": int(round(solved.fun)),
        "milp_variables": len(transitions),
    }


def diffusion_matrix():
    baseline = [0] * 8
    coverage = [np.zeros((512, 512), dtype=np.bool_) for _ in range(12)]
    for input_bit in range(512):
        changed = baseline[:]
        changed[input_bit // 64] ^= 1 << (input_bit % 64)
        reference = baseline[:]
        for round_index in range(12):
            one_round(reference, round_index)
            one_round(changed, round_index)
            delta = [a ^ b for a, b in zip(reference, changed)]
            row = np.zeros(512, dtype=np.bool_)
            for word_index, word in enumerate(delta):
                for bit_index in range(64):
                    row[word_index * 64 + bit_index] = bool((word >> bit_index) & 1)
            coverage[round_index][input_bit] = row

    print("Fixed-zero-baseline avalanche (LSB-first within each word):")
    print("  Ideal random permutation: about 50% flips, expected 131072+-256; "
          "256 is an independent-Bernoulli standard-deviation approximation.")
    print("  Multi-baseline coverage is measured separately by test_nlm512_filters "
          "(262144/262144 sampled pairs at round 3 over 128 baselines).")
    for rounds, matrix in enumerate(coverage, 1):
        flipped = int(np.count_nonzero(matrix))
        print("  rounds=%2d flipped_bits=%6d/262144 (pct=%.2f%%, "
              "expected_ideal=131072+-256, z_score=%+.2f)" %
              (rounds, flipped, 100.0 * flipped / matrix.size,
               (flipped - 131072) / 256.0))
    print("AVALANCHE_MATRIX_12R_BASE_ZERO_BEGIN (512 rows, input bits; 512 output bits)")
    for row in coverage[-1]:
        print("".join("1" if value else "0" for value in row))
    print("AVALANCHE_MATRIX_12R_BASE_ZERO_END")
def z3_pre_chi(state, round_index):
    result = state[:]
    result[0] = result[0] ^ z3.BitVecVal(ROUND_CONSTANTS[round_index], 64)
    for i in range(4):
        summed = result[i] + result[i + 4]
        result[i] = summed
        result[i + 4] = z3.RotateLeft(result[i + 4] ^ summed, RHO[i])
    return result


def z3_chi(state):
    result = []
    for i in range(8):
        base, n = (0, 5) if i < 5 else (5, 3)
        j = i - base
        x0 = state[base + j]
        x1 = state[base + (j + 1) % n]
        x2 = state[base + (j + 2) % n]
        result.append(x0 ^ (~x1 & x2))
    return result


def z3_post_chi(state):
    return [
        z3.RotateLeft(
            state[SIGMA[i]] * z3.BitVecVal(MULTIPLIER, 64), TAU[i]
        )
        for i in range(8)
    ]


def bit_level_sat_search(max_rounds=4, timeout_seconds=60):
    if z3 is None:
        print("Bit-level SMT search: NOT RUN (z3-solver unavailable).")
        return
    print("Bit-level exact differential-pair activity optimization "
          "(timeout=%ds per round):" % timeout_seconds)
    print("  Multiround Z3 searches include bit-blasted 64-bit multiplication "
          "by 0x9e3779b97f4a7c15 mod 2^64; timeout is a solver limitation, "
          "not a discovered characteristic.")
    for rounds in range(1, max_rounds + 1):
        started = time.monotonic()
        optimizer = z3.Optimize()
        optimizer.set(timeout=timeout_seconds * 1000)
        left = [z3.BitVec("x_%d_%d" % (rounds, i), 64) for i in range(8)]
        difference = [z3.BitVec("d_%d_%d" % (rounds, i), 64) for i in range(8)]
        right = [left[i] ^ difference[i] for i in range(8)]
        optimizer.add(z3.Or(*[word != 0 for word in difference]))
        active_boxes = []

        for round_index in range(rounds):
            left = z3_pre_chi(left, round_index)
            right = z3_pre_chi(right, round_index)
            for bit in range(64):
                for base, n in ((0, 5), (5, 3)):
                    active_boxes.append(z3.Or(*[
                        z3.Extract(bit, bit, left[base + j]) !=
                        z3.Extract(bit, bit, right[base + j])
                        for j in range(n)
                    ]))
            left = z3_post_chi(z3_chi(left))
            right = z3_post_chi(z3_chi(right))

        objective = z3.Sum([z3.If(active, 1, 0) for active in active_boxes])
        handle = optimizer.minimize(objective)
        result = optimizer.check()
        elapsed = time.monotonic() - started
        lower = handle.lower()
        upper = handle.upper()
        if (result == z3.sat and z3.is_int_value(lower) and z3.is_int_value(upper)
                and lower.as_long() == upper.as_long()):
            print("  rounds=%d minimum_active_chi_slices=%d status=OPTIMAL "
                  "seconds=%.2f" % (rounds, lower.as_long(), elapsed))
        else:
            print("  rounds=%d status=%s lower=%s upper=%s seconds=%.2f" %
                  (rounds, result, lower, upper, elapsed))


def sampled_sac_bic():
    rng = random.Random(0x5044434E4C4D)
    samples_per_input = 32
    counts = np.zeros(512, dtype=np.int64)
    total_changed = 0
    selected_bits = (0, 73, 146, 219, 292, 365, 438, 511)
    bic_samples = {bit: [] for bit in selected_bits}

    for input_bit in range(512):
        for sample in range(samples_per_input):
            state = [rng.getrandbits(64) for _ in range(8)]
            changed = state[:]
            changed[input_bit // 64] ^= 1 << (input_bit % 64)
            left = permute(state, 12)
            right = permute(changed, 12)
            delta = [a ^ b for a, b in zip(left, right)]
            for word_index, word in enumerate(delta):
                total_changed += word.bit_count()
                for bit_index in range(64):
                    if (word >> bit_index) & 1:
                        counts[word_index * 64 + bit_index] += 1

    pooled_bias = float(np.max(np.abs(counts / (512 * samples_per_input) - 0.5)))
    print("Exploratory SAC: %d samples per input bit, mean avalanche=%.6f bits, "
          "worst pooled output-bit bias=%.6f%%" %
          (samples_per_input, total_changed / (512 * samples_per_input),
           100 * pooled_bias))
    max_corr = 0.0
    for input_bit, rows in bic_samples.items():
        for _ in range(1024):
            state = [rng.getrandbits(64) for _ in range(8)]
            changed = state[:]
            changed[input_bit // 64] ^= 1 << (input_bit % 64)
            left = permute(state, 12)
            right = permute(changed, 12)
            delta = [a ^ b for a, b in zip(left, right)]
            bits = np.zeros(512, dtype=np.float64)
            for word_index, word in enumerate(delta):
                for bit_index in range(64):
                    bits[word_index * 64 + bit_index] = (word >> bit_index) & 1
            rows.append(bits)
        matrix = np.asarray(rows, dtype=np.float64)
        centered = matrix - matrix.mean(axis=0)
        variances = np.sum(centered * centered, axis=0)
        cross = centered.T @ centered
        denom = np.sqrt(np.outer(variances, variances))
        valid = denom > 0
        corr = np.zeros_like(cross)
        corr[valid] = cross[valid] / denom[valid]
        np.fill_diagonal(corr, 0.0)
        max_corr = max(max_corr, float(np.max(np.abs(corr))))
    sample_count = len(bic_samples[selected_bits[0]])
    pair_count = len(selected_bits) * (512 * 511 // 2)
    white_noise_max = math.sqrt(2.0 * math.log(2.0 * pair_count) / sample_count)
    print("Exploratory BIC: selected input bits=%s, samples/bit=%d, "
          "max absolute output-toggle correlation=%.6f (screening only)" %
          (",".join(map(str, selected_bits)), sample_count, max_corr))
    print("  M=%d N=%d expected_white_noise_max=%.6f observed_sigma=%.2f "
          "(approximate multiple-comparison scale, not a significance test)" %
          (pair_count, sample_count, white_noise_max, max_corr * math.sqrt(sample_count)))
    print("SAC/BIC sample sizes are exploratory and do not establish cryptographic bounds.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference-bin", required=True)
    parser.add_argument("--stream-bin", required=True)
    parser.add_argument("--z3-timeout", type=int, default=60,
                        help="per-round Z3 timeout in seconds (default: 60)")
    args = parser.parse_args()
    if args.z3_timeout <= 0:
        parser.error("--z3-timeout must be a positive number of seconds")

    print("Model: exact 12-round nlm512.cpp constants, rho, chi, sigma, multiplier, tau.")
    check_cpp_reference(args.reference_bin, args.stream_bin)

    print("Exact bit-slice chi metrics:")
    for n in (5, 3):
        result = chi_box(n)
        print("  chi_%d: bijective=%s DDT_max=%d/%d p_max=%.8f "
              "LAT_abs_max=%d/%d c_max=%.8f ANF_degree=%d "
              "local_MILP_min_output_weight=%d variables=%d" %
              (n, result["bijective"], result["ddt_max"], 1 << n,
               result["p_max"], result["walsh_max"], 1 << n,
               result["correlation_max"], result["degree"],
               result["milp_min_output_weight"], result["milp_variables"]))
        print("    ANF degree by output bit: %s" %
              ",".join(map(str, result["degree_by_output"])))

    print("Full-round bound status:")
    print("  Each permutation stage is bijective; every nonzero state difference "
          "therefore activates >=1 chi bit-slice per round.")
    print("  rounds | proven active chi bit-slice lower bound | global p_diff/c_lin^2")
    for rounds in range(1, 13):
        print("  %6d | %39d | NOT ESTABLISHED" % (rounds, rounds))
    print("  The local MILP covers one exact chi box only; it is not a full-round "
          "ARX/MILP/SAT search.")
    bit_level_sat_search(timeout_seconds=args.z3_timeout)
    diffusion_matrix()
    sampled_sac_bic()
    print("Global exact differential/linear/boomerang probabilities and "
          "2^-256/2^-512 security margins: NOT ESTABLISHED.")
    print("Bit-level search optimizes active chi slices only, not trail "
          "probabilities or exact differential weights.")


if __name__ == "__main__":
    started = time.monotonic()
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print("ANALYSIS_ERROR: " + str(error), file=sys.stderr)
        sys.exit(1)
    print("analysis_elapsed_seconds=%.2f" % (time.monotonic() - started))
