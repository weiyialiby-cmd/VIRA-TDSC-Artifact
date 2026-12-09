# Full 100-worker protected sessions

Table 7 and Figure 5(a,c,d) measure the complete protocol on one host. Each session runs 100 worker processes, platform P and audit server A for six rounds. P verifies 600 submissions and A audits two per round. History (η = 0.1) and Equal each have three fresh-key repetitions. The folder prefix `B-Equal` denotes the second policy in execution order, recorded internally as `A-Equal`. The 512-round numerical replay and the post-lock comparison in Appendix Table 9 use different workloads and timing boundaries.

## Check the archived observations

From the repository root, use Python 3.12 for verification and install the plotting dependencies in [requirements.txt](../../requirements.txt) to render the figure. These commands start no protocol sessions.

```sh
python -B verify_release.py
python -B crypto/n100_scale/verify_n100.py
python -B crypto/n100_scale/test_n100.py
python -B plotting/plot_prototype_costs.py --language en --output-dir outputs/figures
```

The root manifests cover the files in this distribution. The compact verifier checks 34 shared implementation and input files, reconstructs the six designs, checks the recorded exits and 706 validation outcomes per session, and recomputes the 6-, 30- and 100-worker statistics. It also recomputes all 36 round prefixes from the timestamps and sender totals in [round_prefixes.json](evidence/round_prefixes.json). See [the cost data](evidence/n100_costs.json) and [the original summary](evidence/SUMMARY_N100.md).

Figure 5 shows the History median at each round. The online clock starts at the first weight freeze and ends at each state update. Traffic sums each framed send once across the workers, P and A. Table 7 includes an additional 17-byte shutdown frame after round six. Panel (a) spans the minimum and maximum of three sessions. Panel (b) uses the separate single-report profiles. Peak memory sums simultaneous process samples at 250 ms intervals and then takes the peak for each measure. Shared pages can appear in multiple working sets.

## Provenance and full transcript checks

The release retains each design, session metadata, cost, verification results, resource snapshots and profile. Local paths and command lines were removed from the profiles and aggregate JSON. The controller hashes describe the original measurement drivers. The packaged drivers use the shared modules in [crypto](../) and require an explicit mode. Raw role transcripts, startup logs, sample streams and launch binaries are excluded.

[evidence/SHA256SUMS](evidence/SHA256SUMS) lists the **1,298 original files**. Each session inventory lists 215 original files. These inventories identify the original bytes, including the unredacted profiles. Use the repository manifests to check this compact distribution. With the original archive available separately, the first command below verifies all original hashes, replays the independent checks against the role logs and compares the extracted prefixes. The second extracts prefixes from any complete run into a new file in an existing directory.

```sh
python -B crypto/n100_scale/verify_n100.py --original-output PATH_TO_ORIGINAL_OUTPUT
python -B crypto/n100_scale/extract_prefixes.py PATH_TO_FULL_OUTPUT outputs/round_prefixes.json
```

## Reproduce the workload on Windows

Each round cycles the six benchmark values 16 times and appends the first four. The reference, tolerance and nonce sequence follow the six-worker design. Each session uses fresh 2048-bit Paillier keys, Ed25519, P-256/Fischlin and four verification threads. The original Ryzen 7 5800H host used Windows 11 build 26200 for 6 and 30 workers and build 26300 for 100. The physical memory reserve changed from 2 GiB to 1 GiB. Available memory reached a minimum of 6.923 GiB across 2,524 samples in the 100-worker sessions.

Use 64-bit CPython 3.12.14 with assertions enabled, `cryptography==50.0.2` (OpenSSL 4.0.3 backend) and OpenSSL 3.5.8 for Python SSL and native R5. See [library discovery](../REPRODUCTION.md). Run this preflight to check the environment and designs without creating worker processes.

```sh
python -B crypto/n100_scale/run_n100_scale.py --check-only
```

The following commands start real sessions. The pilot runs the first History repetition. The full schedule rechecks any completed sessions and resumes under the ignored `runs/n100_scale/` directory. A failed pilot stops the schedule. Keep fresh measurements separate from the archived evidence. New keys and timings produce new hashes.

```sh
python -B crypto/n100_scale/run_n100_scale.py --pilot-only
python -B crypto/n100_scale/run_n100_scale.py --run
```
