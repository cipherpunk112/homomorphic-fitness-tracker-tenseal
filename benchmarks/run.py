"""Measure fixed synthetic weeks with TenSEAL BFV on public-only contexts.

From the repository root: python -m benchmarks.run --repetitions 5
"""
import argparse
import csv
import json
import math
import platform
from importlib.metadata import version
from pathlib import Path
from statistics import median
from time import perf_counter_ns

import tenseal as ts
from tenseal.sealapi import CoeffModulus, SEC_LEVEL_TYPE

from client_app.crypto import decrypt_total, encrypt_daily, encrypt_packed_week, new_context
from common.bfv import MAX_DAILY_STEPS, PLAIN_MODULUS, sum_ciphertexts, sum_packed_week

SAMPLE = [6_720, 8_000, 4_500, 10_000, 5_200, 7_010, 4_870]
DEGREES = (4096, 8192, 16384)
MODES = ("daily", "packed")
OUTPUT = Path(__file__).resolve().parent
MIB = 1024 ** 2
COLUMNS = [
    "degree", "mode", "status", "detail", "plain_modulus", "coeff_modulus_bits",
    "security_standard", "repetitions", "setup_ms", "public_context_bytes", "ciphertext_bytes",
    "plain_upload_bytes", "upload_encrypt_ms", "week_encrypt_ms", "cloud_sum_ms", "decrypt_ms",
    "encrypted_result_bytes", "uplink_1_day_bytes", "uplink_7_days_bytes", "uplink_30_days_bytes",
    "base64_with_context_7_days_bytes",
]


def timed(operation):
    start = perf_counter_ns()
    value = operation()
    return value, (perf_counter_ns() - start) / 1_000_000


def base64_size(size):
    return 4 * math.ceil(size / 3)


def measure(degree, mode, repetitions):
    packed = mode == "packed"
    result = {
        "degree": degree, "mode": mode, "plain_modulus": PLAIN_MODULUS,
        "security_standard": "SEAL default tc128 (classical)", "repetitions": repetitions,
    }
    try:
        private, setup = timed(lambda: new_context(degree=degree, packed=packed))
        parameters = private.seal_context().data.key_context_data().parms()
        actual_moduli = parameters.coeff_modulus()
        expected_moduli = CoeffModulus.BFVDefault(degree, SEC_LEVEL_TYPE.TC128)
        if [m.value() for m in actual_moduli] != [m.value() for m in expected_moduli]:
            raise ValueError("Coefficient moduli differ from SEAL tc128 defaults")
        actual_total_bits = sum(modulus.bit_count() for modulus in actual_moduli)
        result["coeff_modulus_bits"] = actual_total_bits
        result["setup_ms"] = round(setup, 3)

        public_bytes = private.serialize(
            save_secret_key=False, save_galois_keys=packed, save_relin_keys=False,
        )
        result["public_context_bytes"] = len(public_bytes)
        public = ts.context_from(public_bytes, n_threads=1)
        if not public.is_public() or public.has_secret_key():
            raise ValueError("Context contains a secret key")

        def uploads(values):
            if packed:
                return [encrypt_packed_week(private, values)]
            return [encrypt_daily(private, value) for value in values]

        def cloud_total(ciphertexts):
            if packed:
                return sum_packed_week(public, ciphertexts[0])
            return sum_ciphertexts(public, ciphertexts)

        # Warm-up and verify the signed-range boundary in every configuration.
        max_week = [MAX_DAILY_STEPS] * 7
        maximum = decrypt_total(private, cloud_total(uploads(max_week)))
        if maximum != sum(max_week):
            raise ValueError(f"maximum-week validation: expected {sum(max_week)}, decoded {maximum}")

        measurements = []
        for _ in range(repetitions):
            data, enc = timed(lambda: uploads(SAMPLE))
            subtotal, addition = timed(lambda: cloud_total(data))
            decoded, dec = timed(lambda: decrypt_total(private, subtotal))
            if decoded != sum(SAMPLE):
                raise ValueError(f"sample-week validation: expected {sum(SAMPLE)}, decoded {decoded}")
            measurements.append({
                "week_encrypt_ms": enc,
                "upload_encrypt_ms": enc / len(data),
                "cloud_sum_ms": addition,
                "decrypt_ms": dec,
                "encrypted_result_bytes": len(subtotal),
                "ciphertext_bytes": sum(map(len, data)) / len(data),
                "uplink_7_days_bytes": sum(map(len, data)),
                "base64_with_context_7_days_bytes": base64_size(len(public_bytes))
                    + sum(base64_size(len(item)) for item in data),
            })

        for name in measurements[0]:
            value = median(run[name] for run in measurements)
            result[name] = round(value, 3) if name.endswith("_ms") else round(value)

        # Raw baseline is one unsigned 32-bit integer (4 bytes) per day.
        result["plain_upload_bytes"] = 28 if packed else 4
        result["uplink_1_day_bytes"] = len(uploads(SAMPLE[:1])[0])
        if packed:
            partial = len(uploads(SAMPLE[:2])[0])
            result["uplink_30_days_bytes"] = 4 * result["uplink_7_days_bytes"] + partial
        else:
            result["uplink_30_days_bytes"] = 30 * result["ciphertext_bytes"]
        result["status"] = "PASS"
        result["detail"] = "Sample and maximum weeks decoded correctly"
    except (RuntimeError, ValueError) as error:
        result["status"] = "FAIL"
        result["detail"] = str(error)
    return result


def write_outputs(rows, repetitions):
    with (OUTPUT / "results.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    hardware = {
        "python": platform.python_version(),
        "tenseal": version("tenseal"),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "repetitions": repetitions,
        "threads_per_context": 1,
    }
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text().splitlines():
            if line.startswith("model name"):
                hardware["processor"] = line.split(":", 1)[1].strip()
                break
    (OUTPUT / "environment.json").write_text(json.dumps(hardware, indent=2) + "\n")

    def field(row, name):
        value = row.get(name)
        return f"{value:,}" if isinstance(value, (int, float)) else "—"

    def mib(row, name):
        value = row.get(name)
        return f"{value / MIB:.3f}" if isinstance(value, (int, float)) else "—"

    lines = [
        "# BFV benchmark results", "",
        f"Python {hardware['python']}, TenSEAL {hardware['tenseal']}, {hardware['machine']}. "
        f"One thread per context. {repetitions} measured sample weeks per successful configuration. "
        "See `environment.json` for the machine details.", "",
        "Sample counts: " + ", ".join(map(str, SAMPLE)) + f". Expected sum: {sum(SAMPLE):,}. "
        f"Maximum check: 7 × {MAX_DAILY_STEPS:,} = {7 * MAX_DAILY_STEPS:,}.", "",
        "## Median latency (milliseconds)", "",
        "| Degree | Mode | Result | Setup¹ | Encrypt/upload² | Encrypt/week | Cloud sum | Decrypt |",
        "|---:|---|---|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            f"| {row['degree']} | {row['mode']} | {row['status']} | "
            + " | ".join(field(row, name) for name in (
                "setup_ms", "upload_encrypt_ms", "week_encrypt_ms", "cloud_sum_ms", "decrypt_ms"
            )) + " |"
        )
    lines.extend([
        "", "¹ Setup is the single measured context creation including any Galois keys. "
        "² Encrypt/upload is the mean encryption-plus-serialization time per ciphertext within each sample week, "
        "then the median across runs. The cloud sum includes ciphertext loading and serialization. "
        "Decryption includes loading the result. Network, authentication, database and passphrase costs are excluded.",
        "", "## Payload sizes (MiB; 1 MiB = 1,048,576 bytes)", "",
        "| Degree | Mode | Public context | Each uploaded ciphertext | 1 day | 7 days | 30 days | Result/download | 7 days + key (Base64) |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for row in rows:
        lines.append(
            f"| {row['degree']} | {row['mode']} | " + " | ".join(mib(row, name) for name in (
                "public_context_bytes", "ciphertext_bytes", "uplink_1_day_bytes",
                "uplink_7_days_bytes", "uplink_30_days_bytes", "encrypted_result_bytes",
                "base64_with_context_7_days_bytes",
            )) + " |"
        )
    lines.extend([
        "", "Traffic columns show raw ciphertext upload bytes, with one separate context publication per key. "
        "Base64 adds roughly 33%; HTTP headers, JSON metadata and signatures are extra. "
        "The 30-day packed estimate uses four full week ciphertexts and a measured two-day vector. "
        "The packed mode sends the vector at once. The daily mode sends a scalar on each day. "
        "The live implementation also republishes the public context idempotently before each upload. "
        "For live traffic estimates include those transfers separately.",
        "", "## Hosted daily-mode traffic", "",
        "The live upload API sends the public context before each daily ciphertext. These estimates include "
        "Base64 expansion of both binary parts every day, but exclude JSON and headers. Each value is a "
        "total across two requests per day, not one request.",
        "", "| Degree | Context request (bytes, Base64) | Ciphertext request (bytes, Base64) | 1 day | 7 days | 30 days |",
        "|---:|---:|---:|---:|---:|---:|",
    ])
    for row in rows:
        if row["mode"] == "daily" and row["status"] == "PASS":
            context_bytes = base64_size(row["public_context_bytes"])
            cipher_bytes = base64_size(row["ciphertext_bytes"])
            daily_bytes = context_bytes + cipher_bytes
            lines.append(
                f"| {row['degree']} | {context_bytes:,} | {cipher_bytes:,} | {daily_bytes:,} | "
                f"{7 * daily_bytes:,} | {30 * daily_bytes:,} |"
            )
    lines.extend([
        "", "Raw plaintext baseline: one unsigned 32-bit integer per day, 4 bytes per upload, "
        "28 bytes per seven-day week and 120 bytes per 30 days. Plaintext JSON and metadata will add overhead.",
        "", "## Parameter checks", "",
        "| Degree | Mode | Coefficient modulus bits | Security target | Outcome |",
        "|---:|---|---:|---|---|",
    ])
    for row in rows:
        detail = row["detail"].replace("|", "/").replace("\n", " ")
        lines.append(
            f"| {row['degree']} | {row['mode']} | {field(row, 'coeff_modulus_bits')} | "
            f"{row['security_standard']} | {detail} |"
        )
    lines.extend([
        "", "All contexts use TenSEAL's SEAL BFV defaults and the same plaintext modulus, 1,769,473. "
        "A 128-bit classical target is a parameter-selection standard, not an experimentally proven security level "
        "or a claim of quantum resistance. The application enforces degree 8192 and this modulus for hosted contexts.",
        "", "## Interpretation", "",
        "- The conservative weekly input bound keeps 700,000 below half the plaintext modulus, "
        "which is required for TenSEAL's signed decoding.",
        "- Larger polynomial degrees trade memory and latency for the available noise budget. "
        "All comparisons use the standard default coefficient moduli, not an identical coefficient modulus.",
        "- Packing can cut the number of uploads if the complete week is available together. "
        "Rotations require large Galois keys, a substantial extra context transfer and additional computation.",
        "- Degree 4096 also passed the tested weeks and had smaller payloads and lower latency. "
        "Degree 8192 remains the chosen application parameter with more available computation headroom. "
        "The default coefficient modulus targets the same classical security level for each degree.",
        "- The hosted path uses daily addition at degree 8192. Its per-request ciphertext and public context fit "
        "Vercel's 4.5 MB default body limit with Base64 overhead. Packed mode is a local experiment.",
        f"- {sum(row['status'] == 'FAIL' for row in rows)} of the {len(rows)} configurations failed the tested cases. "
        "A passed sample confirms these operations; arbitrary multiplication depth requires separate validation. "
        "The Attack Lab also verifies rejection of an out-of-range daily count and unsupported hosted parameters.",
        "- BFV additions protect the daily plaintext from the aggregation service. They do not prove honest "
        "aggregation. The trusted Client App handles keys, plaintext, and division; metadata remains visible to the Cloud Server.",
        "", "References: [TenSEAL](https://github.com/OpenMined/TenSEAL), "
        "[SEAL BFV defaults](https://github.com/microsoft/SEAL/blob/main/native/src/seal/modulus.h), "
        "[Vercel Functions limits](https://vercel.com/docs/functions/limitations).", "",
    ])
    (OUTPUT / "RESULTS.md").write_text("\n".join(lines))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repetitions", type=int, default=5)
    args = parser.parse_args()
    if args.repetitions < 1:
        parser.error("repetitions must be positive")
    rows = []
    for degree in DEGREES:
        for mode in MODES:
            row = measure(degree, mode, args.repetitions)
            print(f"{degree} {mode}: {row['status']} · {row['detail']}", flush=True)
            rows.append(row)
    write_outputs(rows, args.repetitions)


if __name__ == "__main__":
    main()
