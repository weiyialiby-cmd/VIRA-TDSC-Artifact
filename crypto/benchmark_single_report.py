"""Time fresh valid worker reports and their sequential platform admissions on the protected-session code.

Run with Python 3.12 and cryptography installed. The synthetic input is under fixtures/.
The output JSON contains input coordinates, per-report timings and public digests, with warm-ups marked.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import sys
import time
from unittest.mock import patch


def machine_description():
    """Record the CPU, installed RAM and interpreter/crypto versions outside the timed loop."""
    import cryptography
    processor = platform.processor() or platform.machine()
    physical_bytes = None
    if os.name == "nt":
        import ctypes
        import struct
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as cpu:
            processor = winreg.QueryValueEx(cpu, "ProcessorNameString")[0].strip()
        # MEMORYSTATUSEX has two DWORD header fields followed by seven DWORDLONGs.
        memory = ctypes.create_string_buffer(64)
        struct.pack_into("=I", memory, 0, len(memory))
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
            raise ctypes.WinError()
        physical_bytes = struct.unpack_from("=Q", memory, 8)[0]
    elif "SC_PHYS_PAGES" in getattr(os, "sysconf_names", {}):
        physical_bytes = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    return {"processor":processor, "ram_bytes":physical_bytes, "logical_cpus":os.cpu_count(),
            "os":platform.platform(), "python":platform.python_version(),
            "cryptography":cryptography.__version__}


def measure_reports(fixture, api, handler):
    """Run three warm-ups and the 36 archived input slots serially; reject any invalid or reused report."""
    from carat.protocol.pseudonym import PseudonymManager
    interval = tuple(fixture["interval"])
    readings = fixture["reports_integer"]
    if (fixture["paillier_bits"], fixture["q_y"], interval) != (2048, 100, (0,10000)):
        raise ValueError("Unexpected scale-study parameters")
    if len(readings) != 6 or any(len(row) != 6 for row in readings):
        raise ValueError("Expected the original six-round, six-worker input")
    # Provision once. The two measured APIs receive only the public Paillier key.
    public_key = api.PaillierBackend.generate_keypair(bits=2048).public_key
    role_provider = api.CiphertextBoundRangeProofPrototype
    worker_provider = role_provider(api.PaillierBackend(public_key))
    platform_provider = role_provider(api.PaillierBackend(public_key))
    worker_keys = [api.generate_keypair() for _ in range(6)]
    platform_keys = api.generate_keypair()
    task = "VIRA-single-report-benchmark"
    registry = PseudonymManager(task, platform_keys, run_id=task, data_root="a-effect-fixed-input")
    measurements = []
    proof_times = []
    native_verify_range = role_provider.verify_range

    def timed_verify_range(provider, *args, **kwargs):
        """Time the one native R5 call made inside this admission and return its unmodified decision."""
        start = time.perf_counter_ns()
        valid = native_verify_range(provider, *args, **kwargs)
        elapsed = time.perf_counter_ns() - start
        proof_times.append(elapsed)
        return valid

    slots = [(True, 0, worker, readings[0][worker]) for worker in range(3)]
    slots.extend((False, t + 1, worker, value) for t,row in enumerate(readings)
                 for worker,value in enumerate(row))
    for warmup, t, worker, value in slots:
        # As in the session, registration, invitation, credential issuance and verifier setup precede uptake.
        context = dict(run_id=task, task_id=task, round_id=t, q_y=fixture["q_y"],
                       interval_version="fixed-development-0-100")
        pid = registry.generate_pid(worker, t)
        credential = registry.create_credential(worker, t, pid)
        credential_wire = {"canonical_hex":credential.canonical_bytes().hex(), "signature":credential.signature.hex()}
        admission = api.ProtectedReportAdmission(platform_provider, interval, context, {pid:worker_keys[worker].public_key})
        start = time.perf_counter_ns()
        report = api.create_signed_encrypted_report(worker_provider, worker_keys[worker].private_key,
                                                    value, interval, pid=pid, **context)
        worker_ns = time.perf_counter_ns() - start
        # The platform receives a parsed message, matching the post-receive boundary of its native handler.
        message = {"credential":credential_wire,"reports":[handler.report_wire(report)]}
        proof_times.clear()
        with patch.object(role_provider, "verify_range", timed_verify_range):
            start = time.perf_counter_ns()
            accepted, decisions, events = handler.verify_one_message(message, credential, platform_keys, registry,
                                                                     t, worker, admission)
            platform_ns = time.perf_counter_ns() - start
        if (list(accepted) != [pid] or len(decisions) != 1 or not decisions[0]["accepted"]
                or len(events) != 1 or events[0]["event"] != "REPORT_VERIFIED" or len(proof_times) != 1
                or not 0 < proof_times[0] <= events[0]["elapsed_ns"] <= platform_ns):
            raise RuntimeError(f"Single-message validation or timing failed at round {t}, worker {worker}")
        measurements.append({"warmup":warmup, "input_row":0 if warmup else t-1, "worker":worker,
            "context_round":t, "encoded_reading":value, "accepted":True, "report_digest":report.report_digest,
            "ciphertext_sha256":hashlib.sha256(report.ciphertext).hexdigest(),
            "proof_bytes":len(report.range_proof),
            "submission_frame_bytes":4+len(json.dumps(message,sort_keys=True,separators=(",",":"),allow_nan=False).encode()),
            "worker_ns":worker_ns, "platform_ns":platform_ns, "r5_inside_platform_ns":proof_times[0],
            "native_report_verified_ns":events[0]["elapsed_ns"]})
    for key in ("report_digest","ciphertext_sha256"):
        if len({row[key] for row in measurements}) != len(slots):
            raise RuntimeError(f"Repeated {key} across fresh trials")
    return measurements


def main():
    """Load the packaged report components, time the original workload and write one new result file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new raw-and-summary JSON file")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new output filename")
    fixture_path = Path(__file__).resolve().parent / "fixtures/single_report.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    import single_report_handler as handler
    api = handler.crypto_dependencies()
    machine = machine_description()
    started = datetime.now(timezone.utc).isoformat()
    print("Starting three warm-ups and 36 single-report trials",flush=True)
    records = measure_reports(fixture, api, handler)
    measured = [row for row in records if not row["warmup"]]
    summary = {}
    for key in ("worker_ns", "platform_ns", "r5_inside_platform_ns", "native_report_verified_ns"):
        seconds = [row[key]/1e9 for row in measured]
        q1, median, q3 = statistics.quantiles(seconds,n=4,method="inclusive")
        summary[key.removesuffix("_ns")] = {"q1":q1,"median":median,"q3":q3}
    evidence = {"machine":machine, "started_utc":started, "finished_utc":datetime.now(timezone.utc).isoformat(),
        "fixture_sha256":hashlib.sha256(fixture_path.read_bytes()).hexdigest(),
        "driver_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "command":"python -B crypto/benchmark_single_report.py --output NEW.json",
        "clock":"time.perf_counter_ns", "warmups":3,"measured":len(measured),
        "fixture":"Six pre-existing six-worker input rows in row-major order; the first three input slots are also used in warm-up with distinct report randomness and credentials.",
        "worker_boundary":"create_signed_encrypted_report entry to return, including encryption, R5 proof and Ed25519 signing.",
        "platform_boundary":"Parsed submission to native credential validation, report decoding, PID and context checks, worker signature, R5 verification and admission decision; excludes wire encoding, socket transfer, initialization and credential issuance.",
        "r5_boundary":"Single native verify_range call nested inside the platform timer.",
        "native_report_verified_boundary":"The session event starts after credential prechecks at report decoding; it ends with admission and decision bookkeeping.",
        "statistics":"Seconds; ordinary median and linearly interpolated inclusive 25th and 75th percentiles over measured reports.",
        "summary_seconds":summary, "reports":records}
    with args.output.open("x",encoding="utf8") as output:
        json.dump(evidence,output,indent=2,allow_nan=False)
        output.write("\n")
    print(json.dumps(summary,indent=2))

if __name__ == "__main__":
    main()
