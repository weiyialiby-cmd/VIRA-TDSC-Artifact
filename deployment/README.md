# Deployment replay

The historical control scripts use the Python 3.12 standard library. The [current field replay](field_partial_hours/README.md) also uses NumPy and pandas from the repository requirements. Run the following commands from the artifact root. The numerical replay operates offline on provider files you place outside the checkout.

## Verify the historical synchronous controls

```sh
python -B deployment/verify_deployment_results.py
```

This command recalculates reported values and seed-paired intervals from the released per-seed records, then checks the JSON summary and displayed rows for the two prototype M3 panels alongside the original four-method Table 4 and historical EPA quorum rows. Add `--output-dir ../vira-data/verified-rows` to write the verified LaTeX rows to a new directory. The original field comparisons remain available in [results/](results/).

## Obtain the provider files

Download each file from its source and use the following names in `../vira-data/raw/`. If the provider groups files in an outer download archive, extract the named file first. Follow the provider's terms for obtaining and using the data.

| Replay | Provider record | File |
| --- | --- | --- |
| SensEURCity, Antwerp | [Zenodo, version 3.0.0](https://doi.org/10.5281/zenodo.17858205) | `senseurcity_data_v03.zip` |
| CAIRSENSE, Denver CAMP | [EPA DOI](https://doi.org/10.23719/1411532), [Data.gov catalog and workbook resource](https://catalog.data.gov/dataset/cairsense-denver) | `CAIRSENSE_DataFiles.xlsx` |
| EPA NC, Aeroqual AQY | [EPA DOI](https://doi.org/10.23719/1531918), [Data.gov catalog](https://catalog.data.gov/dataset/dataset-long-term-performance-of-six-air-sensors-across-the-united-states), [raw Zenodo deposit](https://doi.org/10.5281/zenodo.14852865) | `Aeroqual_AQY_NC_1_hour_bdate190801_edate210101_220617.csv` |

For EPA NC, use the raw Zenodo deposit and extract `All raw/Hourly/Aeroqual_AQY_NC_1_hour_bdate190801_edate210101_220617.csv` from `EPAAirQualitySensorLongTermPerformance.zip`. The EPA catalog also links a separate ZIP of processed figure data.

The preparation script automatically compares SHA-256 digests and byte lengths with [input_manifest.json](input_manifest.json). For manual verification, hash the exact file bytes of the EPA CSV, the six listed uncompressed Antwerp members of the ZIP, and the three listed uncompressed XML members of the XLSX. The member digests refer to the input data used by the replay and are independent of compression settings. For example, run `sha256sum <filename>` on a file or on an extracted member. On PowerShell, use `Get-FileHash -Algorithm SHA256 -LiteralPath <filename>`. For prepared inputs, the digest covers the UTF-8 JSON value serialized with sorted keys, compact separators and finite values. The publisher minute archives remain external. The [field replay inputs](field_partial_hours/data/) include the device-wise, paired-minute and control hours used in the manuscript.

## Reproduce the site replays

```sh
python -B deployment/prepare_inputs.py --raw-dir ../vira-data/raw --prepared-dir ../vira-data/prepared
python -B deployment/check_deployment_range_alignment.py --prepared-dir ../vira-data/prepared --output ../vira-data/observed-replay.json
python -B deployment/replay_epa_holds.py --prepared-dir ../vira-data/prepared --output ../vira-data/epa-quorum.json
```

- `prepare_inputs.py` reproduces the hourly alignment and calibration with the frozen coverage and quality rules. SensEURCity preparation streams all six selected members and may take several minutes. Pass `--site senseurcity`, `--site cairsense` or `--site epa_nc` to prepare one site at a time. Each site is written after both source and prepared digests verify.
- `check_deployment_range_alignment.py` computes Table 4 at the prototype's integer admission interval `[0, 10000]` with `Q_y = 100` (0–100.00 µg/m³) and computes the deltas from the wider historical replay. It rejects reports outside the interval before applying the hourly quorum. It reports counts, support, publication rates, means and paired intervals. It accepts the same `--site` selectors as preparation.
- `replay_epa_holds.py` reproduces the historical EPA NC quorum comparison. The current manuscript shows both EPA quorums in Table 4. Graded Hold runs in the numerical replay. The live protocol implements binary feedback.
- Each `--output` path must be a new file. Omitting it writes aggregate JSON to standard output.

## Appendix Table 11

The revised availability and recovered-hour panels come from the [device-wise replay](field_partial_hours/README.md). The drift panels retain the synchronous inputs described below.

The observed quorum rows and both four-device drift panels use the prototype's closed encoded interval [0, 10000], equivalent to 0–100.00 µg/m³ at a reading scale of 100. Each present target report receives its full shift before encoding. Admission rejects out-of-range codes before the quorum and lock. The drift replay releases when at least two of the six devices have admitted reports and audits up to two devices every fourth natural hour. Each audited policy selects from its own lock. RPTD sees only admitted reports.

| Development site | Evaluation hours with drift (zero based, inclusive) | 1.5τ offset | 1.1τ offset | Common scored seed-hours at 1.5τ / 1.1τ |
|---|---:|---:|---:|---:|
| SensEURCity | 224–447 | +55.13 µg/m³ | +40.43 µg/m³ | 7,126 / 7,126 of 7,168 |
| CAIRSENSE | 1008–2015 | +25.65 µg/m³ | +18.81 µg/m³ | 10,641 / 10,656 of 32,256 |

Both shifts use the same four devices and Gaussian noise draws within each of the 32 original seeds per site. The audit reference uses σ = 0.15τ and the original M3 rounding and clipping to [0, 1000] µg/m³. The unrounded station reference scores releases. Each seed contributes one MAE per method on hours shared by all five methods. The paired comparisons subtract Equal, RPTD or Beta-Rate MAE from History MAE within each seed and use a two-sided 95% Student interval with 31 degrees of freedom. EPA NC has three device slots.

Regenerate the summary and complete seven-column LaTeX rows from the bundled seed evidence with Python 3.12. The full replay reads the two verified station directories produced by the preparation step above. Supply a new output directory for each command. Omitting `--output-dir` prints the UTF-8 summary JSON to standard output.

```sh
python -B deployment/run_deployment_m3_prototype_range.py --output-dir outputs/m3-from-seeds
python -B deployment/run_deployment_m3_prototype_range.py --prepared-dir ../vira-data/prepared --jobs 4 --output-dir outputs/m3-from-hours
```

The [summary JSON](results/deployment_m3_prototype_range_summary.json) reports admission counts, release support, audit selections and failures by group and policy, reference extrema, MAEs and paired intervals. In the [table rows](results/deployment_m3_prototype_range_rows.tex), the observed quorum and missingness sections use the archived deployment evidence. Both commands reproduce the new drift sections. The [128 per-seed records](results/deployment_m3_prototype_range_seeds.json.gz) support offline verification and contain aggregate measurements only.

The existing `run_deployment_m3_supplement.py` command also produces the two prototype panels with its `--output` and `--tex-output` options. Add `--historical-wide` to reproduce the original 1.5τ comparison at [0, 100000] encoded. Its archived rows are `results/deployment_m3_rows.tex`.
