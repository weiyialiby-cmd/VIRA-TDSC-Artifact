# Field replay with partially available device rosters

Table 4 and Figure 2(a) use the native audit selector (Stage B). At the two development sites each device reports a mean over its own valid minutes when it has at least 45. The station reference independently requires 45 valid minutes. EPA NC uses the publisher's hourly Aeroqual and reference records. Reference-free releases count toward publication. A valid reference is required for scoring and audit. All seven methods use the same two- or three-report gate in the new comparisons.

| Evaluation | Scheduled hours | Quorum two published / scored | Quorum three published / scored | R5 rejected / offered |
| --- | ---: | ---: | ---: | ---: |
| SensEURCity | 672 | 672 / 671 | 672 / 671 | 3 / 4,027 |
| CAIRSENSE | 3,024 | 2,740 / 2,716 | 2,738 / 2,714 | 4 / 13,937 |
| EPA NC | 2,016 | 2,016 / 1,996 | 1,990 / 1,970 | 0 / 6,022 |

The site-specific tolerances are 36.75, 17.10 and 6.36 µg/m³. R5 checks encoded integers in [0,10000], with scale 100. The feedback policies start at 0.5, use a weight floor of 0.05, exponent 2 and scale 1000. Up to two devices are audited every fourth clock hour after release. In Stage A the four binary policies receive Equal's identical ordered devices and audit bits. Graded Hold uses the same devices and their measured residual grades. Both Beta rules use cumulative posterior means. History discounts older receipts with η = 0.5. RPTD uses the reports and its own releases.

## Reproduce from the shipped hourly inputs

Use Python 3.12 and the repository requirements. The archived numerical run used CPython 3.12.14, NumPy 2.3.5 and pandas 3.0.1. Run the following commands **from the repository root**. With these versions regeneration reproduces the published files in place. Use a separate checkout for a comparison of two runs.

```sh
python -B deployment/field_partial_hours/test_field_hours.py
python -B deployment/field_partial_hours/verify_field_results.py
python -B deployment/field_partial_hours/replay_field_hours.py --jobs 6
python -B deployment/field_partial_hours/summarize_replay_metrics.py
python -B deployment/field_partial_hours/time_block_statistics.py
python -B deployment/field_partial_hours/reference_threshold_days.py
python -B deployment/field_partial_hours/verify_field_results.py
```

To start from the original minutes and EPA hourly CSV, obtain the publisher files listed in the [deployment guide](../README.md#obtain-the-provider-files), then run the preparation command before replay. Each required source member is checked against its published byte digest. The rebuilt hourly files are checked against the release, including the original synchronous means. All windows use an exclusive end date.

```sh
python -B deployment/field_partial_hours/prepare_field_hours.py --raw-dir ../vira-data/raw
```

## Evidence and manuscript outputs

| Record | Use |
| --- | --- |
| [Hourly inputs, minute counts and CAIRSENSE recovery](data/) | Complete natural-hour calendars, including warmup. At development sites, paired-device and paired-reference means use exactly the same minutes. Network sensitivity holds the full-hour reference fixed across both inputs. |
| [Seed index](data/seeds.csv) and [96 compressed traces](data/traces/) | Each site/seed file contains all gates, stages and input panels. Negative evaluation-hour indices denote warmup. Each receipt encodes device index, bit and four times the actual feedback. |
| [Per-seed metrics](results/seed_metrics.csv.gz) and [summary](results/method_metrics.csv) | Publication and scoring support, common- and own-release MAE, R5 and audit counts. Slice rates use the slice clock hours. The separate planned-hour rate uses the entire evaluation window. |
| [Expected hourly absolute errors](results/hourly_seed_expectations.csv.gz) and [block means](results/block_metrics.csv.gz) | First average absolute error over the 32 matched seeds, then average hours in each nonempty natural day or Monday-start week. Each block receives one vote. |
| [Seed contrasts](results/seed_contrasts.csv) and [period contrasts](results/block_contrasts.csv) | Marginal paired Student intervals, effective block counts, 10,000 paired whole-block percentile resamples, and wins/ties/losses. The three sites contribute 28/116/84 days and 4/18/13 weeks. |
| [Device sensitivity](data/device_minute_sensitivity.csv) and [release sensitivity](results/minute_sensitivity.csv) | Counts and MAE under independent and paired-minute means at the two development sites. |
| [Printed table inputs and full-precision Figure 2(a) values](paper/) | The source of Table 4, the field attribution and coverage tables, and the English plot. The previous synchronous replay and drift evidence are in [the historical results](../results/). |
| [File inventory](SHA256SUMS), [repeat-run hashes](results/reproduction.json) and [numerical verification](results/verification.json) | All 110 regenerated numerical files and the fixed source inventory match across two complete executions. The source inventory preserves the original study's provenance. The public numerical verifier checks the shipped native source, historical controls and current traces. |

```sh
python -B deployment/field_partial_hours/render_field_comparison.py --field-dir deployment/field_partial_hours --historical-rows deployment/field_partial_hours/control/deployment_m3_rows.tex --output-dir outputs/field-tables
python -B deployment/field_partial_hours/render_field_tables.py --output-dir outputs/field-expanded
python -B plotting/plot_protocol_and_robustness.py --robustness-only --output-dir outputs/figures
python -B deployment/field_partial_hours/field_archive.py
python -B verify_release.py
```
