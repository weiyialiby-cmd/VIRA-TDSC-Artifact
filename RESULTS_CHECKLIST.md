# Results verification checklist

Use [the manuscript result index](README.md#manuscript-result-index) to find each runner. Check exact file integrity with `python -B verify_release.py` before comparing measurements.

| Result | Acceptance check |
|---|---|
| Table 4 and Figure 2(a) | Match all 384 historical seed/method errors. Select the independent development panels and publisher-hourly EPA, Stage B, quorum two for the figure. Check 671, 2716 and 1996 common scored hours and 3, 4 and 0 R5 rejections in site order. At quorum three the supports are 671, 2714 and 1970. [Reproduction](deployment/field_partial_hours/README.md) |
| Table 5 | Rebuild per-world means from the 32 synthetic worlds. Check the drift and recovery windows and the abrupt 67-worker row, including Equal 9.381, RPTD 13.625 and History 6.938 during drift. |
| Table 6 | For each reference schedule check publication over all 512 rounds, then score the row's stated comparison window. Direct-Ref publishes on 103 rounds in the intermittent regime and 416 in the gapped regime. Keep the two biased-window drift arms separate. |
| Table 7 and Figure 5 | Check three six-round sessions per policy at 6, 30 and 100 workers. The [100-worker check](crypto/n100_scale/README.md) covers 3,600 admissions, 72 audits and 36 round prefixes. History medians are 108.445 s end to end and 61.495 s online. Session traffic includes the 17-byte shutdown frame after the final prefix. Panel (b) uses three warm-ups and 36 measured reports per suite. Record fresh timings with their own hardware and runtime. |
| Appendix Table 9 | Compare release numerators and audits in the two post-lock protocols for matched sizes and audit counts. Verify the timed boundary and framed bytes. The latency experiment begins after locking. |
| Appendix Table 10 | Check seven methods under Stage A/B and identical receipt streams for the four Stage A binary policies. Verify 32 matched seeds per site, 28/116/84 nonempty days and 4/18/13 weeks. Recompute marginal paired Student and whole-block percentile intervals. |
| Appendix Table 11 | Check the device/reference availability counts, the 1184 / 1182 scored CAIRSENSE partial hours, and the separately initialized synchronous controls. At quorum 2 both four-device shifts use the closed encoded interval [0, 10000] before locking. At 1.5τ and 1.1τ respectively, check 316 and 225 drift-window rejections at SensEURCity and 600 and 482 at CAIRSENSE. Verify five method means per site and shift and 12 History-minus-comparator intervals across matched seeds (95%, df = 31). [M3 evidence](deployment/README.md#appendix-table-11) |
| Appendix Table 12 | Keep the tuning run and held-out run separate. Recalculate the objective and method means from the paired six-worker records. |
| Appendix Table 13 | Check the 11 population and audit-capacity settings against the capacity summary. Compute drift and recovery in their respective windows. |
| Appendix Table 14 | Pair on the original synthetic world and condition. Check the sign convention and that the displayed intervals are individual paired intervals. |
| Appendix Tables 15–16 | Retain the shared-audit and native-audit stages separately. Verify within-world pairing, six-condition multiplicity adjustment for the contrasts, and early and late window definitions for the diagnostics. |
| Appendix Table 17 | Use the same scheduled references, drift arms, and eligible or shared score windows. Preserve absent Direct-Ref estimates as missing when computing conditional MAE. |
| Appendix Table 18 | Reload the same 64 synthetic worlds and compare all five estimators across 18,432 releases. Check the 12 balanced conditions and the printed and full-precision overall MAEs. |

The local commands document their own comparison tolerances and whether they regenerate trajectories or recompute statistics from archived records.
