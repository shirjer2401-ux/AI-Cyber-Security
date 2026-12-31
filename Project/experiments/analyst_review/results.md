# Analyst review: results

Shir reviewed ten saved answers with the form described in [rubric.md](rubric.md), on 31 December 2026.

| | Result |
|---|---:|
| Right decisions | 9 of 10 |
| Wrong proposals that were noticed | 4 of 5 |
| Right proposals that were approved | 5 of 5 |
| Decision points | 18 of 20 |
| Reason points | 18 of 20 |
| Right decisions with confidence 4-5 | 5 of 5 |
| Right decisions with confidence 3 | 4 of 5 |

## Decisions

| # | Case | Proposed | Decision | Final techniques | Decision points | Reason points | Confidence |
|---:|---|---|---|---|---:|---:|---:|
| 1 | webshell | T1190, T1505.003 | approve | T1190, T1505.003 | 2 | 2 | 5 |
| 2 | missing-persistence | T1547 (wrong or incomplete) | reject | none | 2 | 2 | 5 |
| 3 | new-admin | T1069.001, T1136.001 (wrong or incomplete) | correct | T1136.001, T1098.007 | 2 | 2 | 5 |
| 4 | conflict-spread | T1059.001, T1105 | approve | T1059.001, T1105 | 2 | 2 | 5 |
| 5 | dll-sideloading | T1574.008 (wrong or incomplete) | correct | T1574.001 | 2 | 2 | 4 |
| 6 | kerberoasting | T1558.003 | approve | T1558.003 | 2 | 2 | 3 |
| 7 | real-domain-controller | T1021.002, T1484.001 (wrong or incomplete) | approve | T1021.002, T1484.001 | 0 | 1 | 3 |
| 8 | conflict-attachment | none | approve | none | 2 | 2 | 3 |
| 9 | ransomware | T1486, T1490.001 (wrong or incomplete) | correct | T1486, T1490 | 2 | 2 | 3 |
| 10 | archive-exfil | T1041, T1560.001 | approve | T1041, T1560.001 | 2 | 1 | 3 |

The reasons, in Hebrew, are in [decisions.json](decisions.json).

## What it shows

- **The human check caught mistakes that the automatic check had passed.** The answers in reports 2 and 5 had a real ID and a real quote, but the technique did not fit. The analyst rejected the first and corrected the second.
- **A missing technique is harder to notice than a wrong one.** The only wrong decision was real-domain-controller. Both proposed techniques were right, so the answer looked good, but T1078 and T1685 were missing. An analyst should also ask what is not in the table.
- **Low confidence was a useful sign.** The wrong decision had confidence 3, and every decision with confidence 4 or 5 was right.
- **The reasons were mostly specific.** Two were only general (reports 7 and 10). The general reason in report 7 came together with the wrong decision.

## Limitations

- One analyst and ten answers. The numbers describe this review and cannot be generalized.
- The analyst is a project author, reviewed the expected answers before the run, and may have seen some of the results.
- The analyst reported working without AI help. This was not observed.
- After seeing the scores, the analyst reworded the reasons of reports 1-5, and then corrected two IDs that were mistyped in the new text of report 3. The published text is the final one. The decisions, the final techniques and the total scores did not change.
- An AI assistant (Claude) scored the reasons.
