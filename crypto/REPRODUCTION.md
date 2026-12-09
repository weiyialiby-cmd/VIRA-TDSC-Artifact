# VIRA cryptography and local Socket experiments

Run the commands below from the repository root with Python 3.12 and `cryptography` installed. The P-256 suite also loads the native OpenSSL `libcrypto` used for group operations and modular exponentiation. If the system lookup cannot locate it, set `VIRA_OPENSSL_LIB` to the installed library before running Python. Create a writable `runs` directory and use fresh output paths.

## Run and verify the protocol

```sh
python -B crypto/test_online_r5.py
python -B crypto/run_online_profile.py micro runs/p256-micro.json
python -B crypto/benchmark_single_report.py --output runs/rfc5114-micro.json
python -B crypto/benchmark_verifier_threads.py runs/verifier-threads.json
python -B crypto/run_online_profile.py session runs/protected-session
```

Table 7's per-report benchmark covers three warm-ups and 36 measured submissions. `session` runs six synthetic all-present rounds with six workers in separate worker, platform and audit processes and checks the resulting transcript independently. The original Windows resource-guarded Table 7 schedule, including 6- and 30-worker sessions, is available as `python -B crypto/run_online_profile.py scale runs/protected-scale`. Use `scale6` or `scale30` to reproduce one size. Measured latency and resource use depend on the host.

For the six full 100-worker sessions in Table 7, follow the [100-worker guide](n100_scale/README.md). The archived check below reads the recorded outcomes and reconstructs session medians and round prefixes. The Windows driver requires an explicit measurement switch and writes under `runs/n100_scale/`.

Run the post-lock P–A and Two-share comparison behind Appendix Table 9 with either the complete measured matrix or an untimed correctness smoke test.

```sh
python -B crypto/bench_pa_twoshare_vs_vira.py --output-dir runs/pa-paired
python -B crypto/bench_pa_twoshare_vs_vira.py --check-only --sizes 6 --audit-counts 1 --warmups 0 --measurements 1 --output-dir runs/pa-check
```

The complete matrix uses 6, 30 and 100 synthetic participants, one or two audits, and 3 warm-ups followed by 30 measured pairs per configuration. It excludes client proof generation, upload and credential handling. The Two-share measurement covers online processing with pre-admitted shares and offline triples. `--check-only` checks the signed frames and the plaintext oracle in memory. Actual measurements use local Socket pairs and require permission for local loopback on Windows.

## Recompute archived results

```sh
python -B crypto/check_online_results.py
python -B crypto/n100_scale/verify_n100.py
python -B crypto/bench_pa_results.py --raw crypto/measurements/pa_twoshare_raw.json --output-dir runs/table9
```

`check_online_results.py` checks the archived serial, paired-thread and protected-session aggregates. Historical source digests identify the original measured implementation. The release moves and extracts components for standalone imports, so the historical digests do not represent the packaged drivers. Results under `measurements/` retain documented numeric fields, synthetic workload slots and original archived digests. `fixtures/` contains the synthetic inputs and the frozen coefficients used by the post-lock comparison.

The workloads generate fresh Paillier and signing keys in memory. Local Socket pairs model the protocol's message flow. The experiments do not establish deployment-grade channel isolation. Keep generated role transcripts and diagnostics under `runs/` outside published evidence.
