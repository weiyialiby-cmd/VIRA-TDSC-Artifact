# Numerical simulations

Run these commands from the artifact root using Python 3.12 with the dependencies in the root README. All bundled simulation inputs are synthetic. `common_drift_inputs.zip` contains the 32 frozen 100-worker inputs, baseline trajectories and numerical adapters. The replay checks each archive member against its relative-path inventory and SHA-256 digest before extraction.

## Replay the synthetic experiments

```sh
python -B simulations/run_common_drift.py --from-inputs simulations/common_drift_inputs.zip --jobs 4 --output-dir runs/common-drift
python -B simulations/run_equal_budget.py --from-inputs simulations/common_drift_inputs.zip --jobs 4 --output-dir runs/equal-budget
python -B simulations/replay_audit_capacity.py --from-inputs simulations/common_drift_inputs.zip --jobs 4 --output-dir runs/audit-capacity
python -B simulations/run_100w_ref_regime_replay.py --from-inputs simulations/common_drift_inputs.zip --jobs 4 --output-dir runs/reference-regimes
python -B simulations/replay_six_worker.py
python -B simulations/replay_six_worker_controls.py --replay
```

The first four commands replay all 32 repetitions at their original per-world settings. The capacity replay uses the bundled generator for the 6-, 30- and 100-worker populations. The reference-regime checker uses the adjacent common-drift and equal-budget ledgers as published cross-checks. Use `--jobs 1` to limit process concurrency. The six-worker control replay regenerates 128 held-out worlds for the archived selected settings and checks their results against the published ledgers. The fixed-control and tuning summaries use archived repetitions and parameter scores. The six-worker offline replay re-executes the five estimators on 64 synthetic worlds and checks all 12 case rows and the five overall means.

## Quick checks and table generation

```sh
python -B -m unittest discover -s simulations -p 'test_*.py'
python -B simulations/replay_six_worker_controls.py
python -B simulations/replay_six_worker_controls.py --replay --world-limit 1
python -B simulations/render_common_drift_tables.py --output-dir runs/common-drift-tables
```

After the equal-budget replay, `python -B simulations/render_equal_budget_appendix.py --directory runs/equal-budget` generates the two interval panels and the early/late diagnostic rows from that run's tables. The archived `.tex` fragments use the manuscript's precision and cell order.

| Paper result | Evidence in this directory |
| --- | --- |
| §6.2 and Appendix Table 12 | `replay_six_worker_controls.py` and `six_worker_*_world_scores.csv` |
| Table 5 and Appendix Table 14 | `run_common_drift.py` and the `common_drift_*` results. Table 5's Beta-Rate entries come from the equal-budget stage B run. |
| Appendix Table 13 | `replay_audit_capacity.py` and `audit_capacity_*` |
| Appendix Tables 15–16 | `run_equal_budget.py`, `render_equal_budget_appendix.py` and `equal_budget_*` |
| Table 6 and Appendix Table 17 | `run_100w_ref_regime_replay.py` and `ref_regime_*` results. The continuous-reference row in Table 6 uses Table 5. |
| Appendix Table 18 and Figure 2(c,d) | `replay_six_worker.py`, `six_worker_offline_inputs.json.gz` and `backend_table_rows.tex` |

`verify_six_worker_scores.py --project-root PATH` is an additional check for maintainers with access to the full historical per-round archive. The two portable six-worker entry points above use the supplied artifact files.
