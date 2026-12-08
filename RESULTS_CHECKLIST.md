# Results verification checklist

Use [the manuscript result index](README.md#manuscript-result-index) to find each runner. Check exact file integrity with `python -B verify_release.py` before comparing measurements.

| Result | Acceptance check |
|---|---|
| Table 4 | Verify 32 original seeds per site. Apply the inclusive encoded interval `[0, 10000]` before locking. Check 7 rejections among 19,204 evaluation reports, no publication change, and common scoring counts of 666, 1,531 and 1,996. Score all four methods on the same hours. |
| Table 5 | Rebuild per-world means from the 32 synthetic worlds. Check the drift and recovery windows and the abrupt 67-worker row, including Equal 9.381, RPTD 13.625 and History 6.938 during drift. |
| Table 6 | For each reference schedule check publication over all 512 rounds, then score the row's stated comparison window. Direct-Ref publishes on 103 rounds in the intermittent regime and 416 in the gapped regime. Keep the two biased-window drift arms separate. |
| Table 7 | Check accepted-report counts, six completed rounds for each scale session and the original three warm-ups plus 36 measured reports per single-report profile. Recalculate medians from the archived observations. Record new timings with their own hardware and runtime. |
| Appendix Table 9 | Compare release numerators and audits in the two post-lock protocols for matched sizes and audit counts. Verify the timed boundary and framed bytes. The latency experiment begins after locking. |
| Appendix Table 10 | Preserve the publisher reference-quality rule and score the common hours after warm-up. Verify the different scored supports at the two EPA NC thresholds. |
| Appendix Table 11 | Check the observed rows at quorums 2 and 3. At quorum 2 both four-device shifts use the closed encoded interval [0, 10000] before locking. At 1.5τ and 1.1τ respectively, check 316 and 225 drift-window rejections at SensEURCity and 600 and 482 at CAIRSENSE. Verify five method means per site and shift and 12 History-minus-comparator intervals across matched seeds (95%, df = 31). [M3 evidence](deployment/README.md#appendix-table-11) |
| Appendix Table 12 | Keep the tuning run and held-out run separate. Recalculate the objective and method means from the paired six-worker records. |
| Appendix Table 13 | Check the 11 population and audit-capacity settings against the capacity summary. Compute drift and recovery in their respective windows. |
| Appendix Table 14 | Pair on the original synthetic world and condition. Check the sign convention and that the displayed intervals are individual paired intervals. |
| Appendix Tables 15–16 | Retain the shared-audit and native-audit stages separately. Verify within-world pairing, six-condition multiplicity adjustment for the contrasts, and early and late window definitions for the diagnostics. |
| Appendix Table 17 | Use the same scheduled references, drift arms, and eligible or shared score windows. Preserve absent Direct-Ref estimates as missing when computing conditional MAE. |
| Appendix Table 18 | Reload the same 64 synthetic worlds and compare all five estimators across 18,432 releases. Check the 12 balanced conditions and the printed and full-precision overall MAEs. |

The local commands document their own comparison tolerances and whether they regenerate trajectories or recompute statistics from archived records.
