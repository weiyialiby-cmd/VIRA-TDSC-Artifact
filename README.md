# VIRA reproducibility artifact

This artifact accompanies the VIRA manuscript. It contains the protected aggregation and audit prototype, synthetic replay inputs, published-result summaries, field replay tools, and figure renderers. Run the commands below from the repository root.

## Environment

- Python 3.12 and the packages in `requirements.txt`.
- A native OpenSSL `libcrypto` with P-256 support, in addition to the OpenSSL used by the `cryptography` Python package. The P-256 implementation calls native curve operations through `ctypes`. See [the cryptography instructions](crypto/REPRODUCTION.md) for library discovery and Windows-specific resource measurements.
- Matplotlib for figure generation. The English figures use standard fonts. Chinese figure variants additionally require a CJK font.

```sh
python -m venv .venv
# Activate .venv using the command for your shell.
python -m pip install -r requirements.txt
python -B verify_release.py
python -c "from pathlib import Path; Path('outputs').mkdir(exist_ok=True)"
```

The verifier checks the released files against `MANIFEST.sha256` and the identical `SHA256SUMS` inventory and inspects archive members. The `outputs/`, `runs/` and `local-data/` directories hold local material and are ignored by Git.

## Protected prototype

Check the six archived full 100-worker sessions and reproduce the Table 7 medians and Figure 5 inputs without starting any protocol processes.

```sh
python -B crypto/n100_scale/verify_n100.py
python -B plotting/plot_prototype_costs.py --language en --output-dir outputs/figures
```

The [100-worker guide](crypto/n100_scale/README.md) describes the compact evidence, the separate inventory of 1,298 original files, full transcript checks and the Windows runner. Each six-round session includes worker proofs, platform admission and two audits per round.

Run the P-256/Fischlin single-report profile with three warm-ups and 36 measured reports. Use a new result path.

```sh
python -B crypto/run_online_profile.py micro outputs/single-report.json
```

Run a six-worker, six-round protected session with separate processes and local sockets. Use a new output directory for each complete session.

```sh
python -B crypto/run_online_profile.py session outputs/protected-session
```

Run the post-lock P–A comparison against Two-share with one audit and one trial as a quick local check.

```sh
python -B crypto/bench_pa_twoshare_vs_vira.py --output-dir outputs/pa-socket --sizes 6 --audit-counts 1 --warmups 0 --measurements 1
```

The [cryptography instructions](crypto/REPRODUCTION.md) describe the full timing matrix, output fields, and archived measurement checks. Timings vary with the host. Keep generated traces under `outputs/` or `runs/`.

## Numerical reproduction and figures

Run the 100-worker common-drift replay on the bundled synthetic inputs.

```sh
python -B simulations/run_common_drift.py --from-inputs simulations/common_drift_inputs.zip --output-dir outputs/common-drift
```

See the [simulation instructions](simulations/README.md) for the reference schedules, equal-budget and capacity scans, fixed and tuned six-worker comparisons, and six-worker offline clipping replay. Those instructions identify which routes recompute trajectories and which check archived measurements.

Regenerate Figures 1–5 and their supported TeX rows from the figure inputs and archived summaries.

```sh
python -B plotting/render_paper_figures.py --output-dir outputs/figures
```

## Field replay on partial device rosters

The [field replay](deployment/field_partial_hours/README.md) ships all 96 seed traces, hourly inputs, uncertainty estimates and editable table inputs. Table 4 and Figure 2(a) use device-wise development hours and EPA NC publisher hours. The historical synchronous controls remain in [deployment/results](deployment/results/).

```sh
python -B deployment/field_partial_hours/verify_field_results.py
```

## Public field datasets

Download field data separately to the sibling directory `../vira-data/raw/`. Use the source files and directory layout in the [field replay guide](deployment/README.md). It identifies the study-specific publisher files or archive members, the expected SHA-256 digests where available, and the procedure to verify them before preparation or replay. Compressed member checks apply to the specified uncompressed member bytes. Follow each publisher's terms for the original data.

For a whole-file checksum, run `Get-FileHash -Algorithm SHA256 <file>` in PowerShell or `sha256sum <file>` on a Unix-like system. Compare each digest with the matching entry in the field-input manifest. For the selected ZIP or workbook members, use the preparation script's member checks.

| Site | Source |
|---|---|
| SensEURCity, Antwerp | [Zenodo dataset, version 3.0.0](https://doi.org/10.5281/zenodo.17858205) |
| CAIRSENSE, Denver | [U.S. EPA catalog record and workbook](https://catalog.data.gov/dataset/cairsense-denver), [dataset DOI](https://doi.org/10.23719/1411532) |
| EPA NC, Research Triangle Park | [U.S. EPA catalog record](https://catalog.data.gov/dataset/dataset-long-term-performance-of-six-air-sensors-across-the-united-states), [EPA dataset DOI](https://doi.org/10.23719/1531918), [raw sensor deposit](https://doi.org/10.5281/zenodo.14852865) |

```sh
python -B deployment/verify_deployment_results.py
python -B deployment/prepare_inputs.py --raw-dir ../vira-data/raw --prepared-dir ../vira-data/prepared
python -B deployment/check_deployment_range_alignment.py --prepared-dir ../vira-data/prepared --output ../vira-data/observed-replay.json
python -B deployment/run_deployment_m3_prototype_range.py --prepared-dir ../vira-data/prepared --output-dir outputs/m3-from-hours
```

## Manuscript result index

| Manuscript location | Result and reproduction entry |
|---|---|
| Table 4 and Fig. 2(a) | [Historical controls, uniform gates and primary Stage B figure data](deployment/field_partial_hours/README.md) |
| Table 5 | 100-worker common drift in [simulations](simulations/README.md) |
| Table 6 | Continuous-reference comparison from the common-drift run and outage and bias results from the [reference-regime scan](simulations/README.md) |
| Table 7 and Figure 5 | [6- and 30-worker sessions and single-report profiles](crypto/REPRODUCTION.md) and [100-worker sessions and cumulative costs](crypto/n100_scale/README.md) |
| Appendix Table 9 | Post-lock P–A socket coordination and Two-share comparison in [crypto](crypto/REPRODUCTION.md) |
| Appendix Table 10 | [Shared and native audits, seven methods, and seed/day/week intervals](deployment/field_partial_hours/README.md) |
| Appendix Table 11 | [Device availability and recovered hours](deployment/field_partial_hours/README.md) together with four-device M3 drift at SensEURCity and CAIRSENSE. Both drift offsets (1.5τ and 1.1τ) use prototype admission on the encoded interval [0, 10000]. [Replay and archived results](deployment/README.md#appendix-table-11) |
| Appendix Table 12 | Fixed and tuned six-worker policy controls in [simulations](simulations/README.md) |
| Appendix Table 13 | Audit-capacity replay in [simulations](simulations/README.md) |
| Appendix Table 14 | Common-drift paired intervals in [simulations](simulations/README.md) |
| Appendix Tables 15–16 | Equal-budget contrasts and diagnostics in [simulations](simulations/README.md) |
| Appendix Table 17 | Reference availability and bias scan in [simulations](simulations/README.md) |
| Appendix Table 18 | Six-worker offline clipping and median replay in [simulations](simulations/README.md) |

Use the [result checklist](RESULTS_CHECKLIST.md) to match file integrity, input selection, scoring support, and aggregation rules to the manuscript. Keep the manuscript version and this artifact's commit identifier together when reporting a reproduction.
