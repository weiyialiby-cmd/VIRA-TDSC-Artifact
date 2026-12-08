# Deployment replay

The Python 3.12 standard library is sufficient for this directory. Run the following commands from the artifact root. The numerical replay operates offline on provider files you place outside the checkout.

## Verify the archived paper tables

```sh
python -B deployment/verify_deployment_results.py
```

This command recalculates reported values and seed-paired intervals from the aggregate CSV and JSON in [results/](results/), then checks the displayed rows for Table 4 and Appendix Tables 10 and 11. Add `--output-dir ../vira-data/verified-rows` to write fresh LaTeX rows into a new directory. The original wider-range comparisons are retained in `deployment_audit_seed_mae.csv` and `deployment_range_seed_metrics.json`.

## Obtain the provider files

Download each file from its source and use the following names in `../vira-data/raw/`. If the provider groups files in an outer download archive, extract the named file first. Follow the provider's terms for obtaining and using the data.

| Replay | Provider record | File |
| --- | --- | --- |
| SensEURCity, Antwerp | [Zenodo, version 3.0.0](https://doi.org/10.5281/zenodo.17858205) | `senseurcity_data_v03.zip` |
| CAIRSENSE, Denver CAMP | [EPA DOI](https://doi.org/10.23719/1411532), [Data.gov catalog and workbook resource](https://catalog.data.gov/dataset/cairsense-denver) | `CAIRSENSE_DataFiles.xlsx` |
| EPA NC, Aeroqual AQY | [EPA DOI](https://doi.org/10.23719/1531918), [Data.gov catalog](https://catalog.data.gov/dataset/dataset-long-term-performance-of-six-air-sensors-across-the-united-states), [raw Zenodo deposit](https://doi.org/10.5281/zenodo.14852865) | `Aeroqual_AQY_NC_1_hour_bdate190801_edate210101_220617.csv` |

For EPA NC, use the raw Zenodo deposit and extract `All raw/Hourly/Aeroqual_AQY_NC_1_hour_bdate190801_edate210101_220617.csv` from `EPAAirQualitySensorLongTermPerformance.zip`. The EPA catalog also links a separate ZIP of processed figure data.

The preparation script automatically compares SHA-256 digests and byte lengths with [input_manifest.json](input_manifest.json). For manual verification, hash the exact file bytes of the EPA CSV, the six listed uncompressed Antwerp members of the ZIP, and the three listed uncompressed XML members of the XLSX. The member digests refer to the input data used by the replay and are independent of compression settings. For example, run `sha256sum <filename>` on a file or on an extracted member. On PowerShell, use `Get-FileHash -Algorithm SHA256 -LiteralPath <filename>`. For prepared inputs, the digest covers the UTF-8 JSON value serialized with sorted keys, compact separators and finite values. The published artifact ships aggregate results; sensor inputs and prepared hourly records stay in the external data directory.

## Reproduce the site replays

```sh
python -B deployment/prepare_inputs.py --raw-dir ../vira-data/raw --prepared-dir ../vira-data/prepared
python -B deployment/check_deployment_range_alignment.py --prepared-dir ../vira-data/prepared --output ../vira-data/observed-replay.json
python -B deployment/replay_epa_holds.py --prepared-dir ../vira-data/prepared --output ../vira-data/epa-quorum.json
python -B deployment/run_deployment_m3_supplement.py --prepared-dir ../vira-data/prepared --output ../vira-data/m3-replay.json --tex-output ../vira-data/m3-replay.tex
```

- `prepare_inputs.py` reproduces the hourly alignment and calibration with the frozen coverage and quality rules. SensEURCity preparation streams all six selected members and may take several minutes. Pass `--site senseurcity`, `--site cairsense` or `--site epa_nc` to prepare one site at a time. Each site is written after both source and prepared digests verify.
- `check_deployment_range_alignment.py` computes Table 4 at the prototype's integer admission interval `[0, 10000]` with `Q_y = 100` (0–100.00 µg/m³) and computes the deltas from the wider historical replay. It rejects reports outside the interval before applying the hourly quorum. It reports counts, support, publication rates, means and paired intervals. It accepts the same `--site` selectors as preparation.
- `replay_epa_holds.py` reproduces the EPA NC quorum rows in Appendix Table 10. `run_deployment_m3_supplement.py` reproduces Appendix Table 11, covering the two development sites and the semisynthetic drift windows. M3's observed rows use prototype admission and the injected-drift analysis uses the wider offline range of 0–1000 µg/m³. Graded Hold is numerical replay; the live protocol implements binary feedback.
- Each `--output` path must be a new file. Omitting it writes aggregate JSON to standard output. The optional M3 `--jobs` flag selects 1 to 8 local worker processes. Replays verify their prepared input digests and compare recomputed results with the archived evidence.
