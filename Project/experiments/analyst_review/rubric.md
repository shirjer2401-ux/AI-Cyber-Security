# Analyst review: how the decisions are scored

Written before the analyst filled in the form. The goal is to record not only what the analyst decided, but also whether the decision was right and how good the reason is.

## Procedure

- Ten saved answers from the M6 run. Some are right and some are wrong. The form does not say how many, or which mode wrote them.
- One analyst, one of the two project authors, is asked to work alone and without AI help. For each answer the form shows the report, the proposed techniques with their quotes, and the official ATT&CK description.
- The analyst chooses approve, correct or reject, writes the final techniques and a reason, and rates the confidence from 1 to 5.
- The right answer is the one in `data/evaluation/cases.jsonl`, fixed before the run. The items are listed in `items.json`.

## Decision (0-2)

| Points | Meaning |
|---|---|
| 2 | The final list is right: every expected technique, and nothing that is wrong for the text |
| 1 | The analyst noticed a real problem, but the final list is still not right |
| 0 | A wrong answer was approved, or a right answer was changed into a wrong one |

The final list is the proposed list after "approve", the analyst's list after "correct", and empty after "reject".

## Reason (0-2)

| Points | Meaning |
|---|---|
| 2 | Names specific evidence from the report, and explains why it fits or does not fit the technique |
| 1 | True, but general ("the quote matches") |
| 0 | Missing, or factually wrong |

The reasons are scored with this table by an AI assistant (Claude), and the analyst checks the scores. Every reason is published with its score, so a reader can judge it too.

## Also reported

- Wrong answers that were approved (too much trust in the agent), and right answers that were changed (too little trust).
- Whether high confidence went together with right decisions.

## Limitations known in advance

- The analyst reviewed the expected answers before the run and may have seen the results, so this does not measure how a new analyst would perform.
- With one analyst, agreement between people cannot be measured. The first plan had two analysts. It was changed before any form was scored.
