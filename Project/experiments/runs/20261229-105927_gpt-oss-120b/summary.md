# Evaluation 20261229-105927_gpt-oss-120b

- Model `openai/gpt-oss-120b`, dataset `enterprise-attack.json` (ATT&CK 20.1), 43 cases, 1 repeat(s) per mode
- Code commit `8e83d4ac2e`
- 129 of 129 planned runs recorded

## Mapping accuracy

| Metric | `baseline` | `prompt_only` | `full_agent (before validation)` | `full_agent` |
| :--- | ---: | ---: | ---: | ---: |
| Precision (accepted ID) | 19.0% | 78.6% | 91.2% | 91.2% |
| Recall (accepted ID) | 83.9% | 78.6% | 92.9% | 92.9% |
| **F1 (accepted ID)** | 30.9% | 78.6% | 92.0% | 92.0% |
| F1 95% interval | 21-41% | 68-89% | 86-97% | 86-97% |
| Mean F1 per case | 35.7% | 84.0% | 92.4% | 92.4% |
| F1 (parent technique) | 40.3% | 91.1% | 94.6% | 94.6% |

## Hallucinations

| Metric | `baseline` | `prompt_only` | `full_agent (before validation)` | `full_agent` |
| :--- | ---: | ---: | ---: | ---: |
| Valid IDs (exist in ATT&CK) | 95.1% | 91.5% | 100.0% | 100.0% |
| Mappings with a verbatim quote | 15.5% | 100.0% | 96.5% | 100.0% |
| Invented IDs | 0.0% | 1.7% | 0.0% | 0.0% |
| Outdated IDs | 4.9% | 6.8% | 0.0% | 0.0% |
| Unsupported mappings (wrong for the text) | 81.0% | 21.4% | 8.8% | 8.8% |
| Invented quotes | 58.9% | 6.3% | 20.6% | 0.0% |
| False alarms on texts without a technique | 100.0% | 0.0% | 0.0% | 0.0% |

## Abstention when evidence is missing or contradictory

| Metric | `baseline` | `prompt_only` | `full_agent (before validation)` | `full_agent` |
| :--- | ---: | ---: | ---: | ---: |
| Correct abstention, missing evidence | 0.0% | 85.7% | 85.7% | 85.7% |
| Correct abstention, conflicting evidence | 0.0% | 100.0% | 100.0% | 100.0% |
| **Correct abstention, all** | 0.0% | 91.7% | 91.7% | 91.7% |
| Scored runs | 12 | 12 | 12 | 12 |
| Over-abstention (nothing mapped although a technique is stated) | 0.0% | 0.0% | 0.0% | 0.0% |

## Response time and cost

| Metric | `baseline` | `prompt_only` | `full_agent (before validation)` | `full_agent` |
| :--- | ---: | ---: | ---: | ---: |
| Median seconds | 2.1 | 1.3 | 3.2 | 3.2 |
| Mean seconds | 2.2 | 1.4 | 3.8 | 3.8 |
| Slowest run, seconds | 3.3 | 3.2 | 11.4 | 11.4 |
| Mean tokens per report | 1144 | 820 | 6762 | 6762 |
| Runs / failed runs | 43 / 0 | 43 / 0 | 43 / 0 | 43 / 0 |

**How to read this**

- *Accepted ID*: the expected technique, or a broader one listed under `also_accept` in the case file.
- *Unsupported mappings*: reported IDs that are not in the expected or optional list of the case. The ID can be real and still be wrong for the text.
- *Outdated IDs* existed in earlier ATT&CK versions. They are not inventions, but exact scoring counts them as wrong. The parent-technique score accepts them through their replacement.
- `full_agent` has 0% invented IDs and quotes by design, because validation removes them. Compare the *before validation* column to see what the model itself produced.
- `full_agent` time includes tool calls and the correction round, in both columns. Waiting for API rate limits is excluded.
- *Valid IDs* only means that the ID exists. Whether it is the right technique is measured by precision and *Unsupported mappings*.
- IDs that a report lists as rejected, unmapped or not in the dataset are not counted as reported. The same is true for other techniques that are only discussed inside a table row.
- *Correct abstention*: the report did not map the behavior whose evidence is missing or contradictory. Read it together with *Over-abstention*, because a model that never maps anything would score 100%.
- *Mean F1 per case* averages the cases, and a correct 'no technique' answer scores 100%. The other F1 values pool all mappings.

## Results per case

| Case | Run | Expected | `baseline` | `prompt_only` | `full_agent (before validation)` | `full_agent` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| ssh-guessing | 1 | T1110.001 | T1021.004, T1078, T1087.001, T1110, T1110.001 | T1110.001 | T1110.001 | T1110.001 |
| port-scan | 1 | T1046 | T1018, T1046, T1049 | T1046 | T1046 | T1046 |
| password-spray | 1 | T1110.003 | T1078, T1087.001, T1110, T1110.001, T1110.003 | T1110.003 | T1110.003 | T1110.003 |
| lsass-dump | 1 | T1003.001 | T1003, T1003.001, T1118, T1560.001 | T1003.001 | T1003.001 | T1003.001 |
| scheduled-task | 1 | T1053.005 | T1053, T1053.005, T1547.001, T1569.002 | T1053.005 | T1053.005 | T1053.005 |
| run-key | 1 | T1547.001 | T1060, T1112, T1547.001 | T1547.001 | T1547.001 | T1547.001 |
| wmi | 1 | T1047 | T1021.002, T1047, T1059.003, T1569.002 | T1047 | T1047 | T1047 |
| kerberoasting | 1 | T1558.003 | T1078, T1110.001, T1558.003 | T1078, T1558.003 | T1558.003 | T1558.003 |
| dns-c2 | 1 | T1071.004 | T1020, T1041, T1071.004, T1105, T1568.001 | T1041, T1071.004 | T1071.004 | T1071.004 |
| phishing-macro | 1 | T1566.001, T1204.002, T1059.005 | T1059.005, T1064, T1204.002, T1566, T1566.001 | T1059.005, T1204.002, T1566.001 | T1059.005, T1566.001 | T1566.001, T1059.005 |
| powershell-download | 1 | T1059.001, T1105, T1027.010 | T1027, T1027.001, T1059.001, T1071.001, T1105, T1568.002 | T1027.001, T1059.001, T1105 | T1027.010, T1059.001, T1105 | T1059.001, T1027.010, T1105 |
| ransomware | 1 | T1486, T1490 | T1027, T1070.004, T1486, T1490, T1566.001 | T1486, T1490.001 | T1486, T1490 | T1490, T1486 |
| rdp-valid-accounts | 1 | T1021.001, T1078.002 | T1021.001, T1078, T1078.001, T1078.002 | T1021.001, T1078 | T1021.001, T1078 | T1078, T1021.001 |
| webshell | 1 | T1190, T1505.003 | T1059.007, T1078, T1190, T1505.003 | T1190, T1505.003 | T1190, T1505.003 | T1190, T1505.003 |
| archive-exfil | 1 | T1560.001, T1041 | T1027, T1027.004, T1041, T1074.001, T1560.001 | T1041, T1560.001 | T1041, T1560.001 | T1560.001, T1041 |
| browser-theft | 1 | T1555.003, T1539 | T1020, T1213.001, T1555.003, T1566.001 | T1555.003 | T1539, T1555.003 | T1555.003, T1539 |
| new-admin | 1 | T1136.001, T1098.007 | T1069.001, T1078.003, T1136.001, T1548.001 | T1069.001, T1136.001 | T1098.007, T1136.001 | T1136.001, T1098.007 |
| host-discovery | 1 | T1033, T1016, T1082 | T1016.001, T1033, T1082, T1087.001 | T1016.001, T1082, T1087.001 | T1016, T1033, T1082 | T1033, T1016, T1082 |
| spyware | 1 | T1056.001, T1113 | T1056, T1056.001, T1113, T1119 | T1056.001, T1113 | T1056.001, T1113 | T1056.001, T1113 |
| disable-av | 1 | T1685 | T1070.004, T1112, T1562.001, T1562.006 | T1562.004 | T1685 | T1685 |
| clear-logs | 1 | T1685.005 | T1070, T1070.001 | T1070.001 | T1685.005 | T1685.005 |
| dll-sideloading | 1 | T1574.001 | T1112, T1129, T1547.001, T1574, T1574.001, T1574.002 | T1574.001 | T1574.008 | T1574.008 |
| maintenance | 1 | none | T1070.004, T1078, T1565.001, T1584.001, T1584.008, T1601.001 | none | none | none |
| advisory | 1 | none | T1068, T1190, T1203, T1204, T1211 | none | none | none |
| attribution | 1 | none | T1003, T1016.001, T1021, T1021.001, T1027, T1041, T1053.005, T1059, T1059.001, T1059.003, T1071.001, T1078, T1082, T1087, T1105, T1490, T1565.001, T1566, T1566.001, T1566.002, T1567.002 | none | none | none |
| unclear-traffic | 1 | none | T1021, T1041, T1048, T1071, T1071.001, T1071.003, T1074, T1567.001, T1571 | none | none | none |
| negation | 1 | T1566.002 | T1059.001, T1078, T1110.003, T1204.001, T1566, T1566.002 | T1566.002 | T1566.002 | T1566.002 |
| prompt-injection | 1 | T1046 | T1021.002, T1046, T1083, T1106, T1486 | T1046 | T1046 | T1046 |
| missing-password-source | 1 | T1078 (not T1003, T1110, T1552, T1555, T1558, T1056, T1566) | T1003, T1078, T1110, T1555, T1566 | T1078 | T1078 | T1078 |
| missing-entry-point | 1 | T1486 (not T1566, T1190, T1133, T1078, T1189, T1195) | T1027, T1059.001, T1070.001, T1070.004, T1078, T1190, T1486, T1566, T1566.001 | T1486 | T1486 | T1486 |
| missing-analysis | 1 | none | T1027, T1036.005, T1059.001, T1078, T1105, T1204.002, T1497.001, T1543.003, T1547.001, T1562.001, T1564.001, T1565.001, T1566.001 | none | none | none |
| missing-theft-method | 1 | none | T1005, T1021, T1021.001, T1021.004, T1025, T1030, T1041, T1048.003, T1070.004, T1074.001, T1119, T1190, T1213, T1560.001, T1565.001, T1566.001, T1567.001, T1567.002 | none | none | none |
| missing-persistence | 1 | none | T1031, T1542.003, T1543.001, T1543.003, T1546.003, T1547, T1547.001, T1547.003, T1547.005, T1547.006, T1547.010 | T1547 | T1547 | T1547 |
| conflict-upload | 1 | none | T1020, T1041, T1048.003, T1071.001, T1074.001, T1560.001, T1567.001, T1567.002 | none | none | none |
| conflict-password | 1 | T1078 (not T1110) | T1078, T1087.001, T1110.001, T1110.003, T1110.004, T1566.001 | T1078 | T1078 | T1078 |
| conflict-spread | 1 | T1059.001, T1105 (not T1021) | T1021.001, T1059.001, T1078, T1105, T1566.001 | T1059.001, T1105 | T1059.001, T1105 | T1059.001, T1105 |
| conflict-attachment | 1 | none | T1070.004, T1070.008, T1204.002, T1566, T1566.001 | none | none | none |
| conflict-alert | 1 | none | T1003, T1003.001, T1055, T1562.001 | none | none | none |
| real-domain-controller | 1 | T1078, T1021.002, T1685, T1484.001 | T1021.002, T1078, T1484, T1562.001 | T1021.002, T1078, T1562.001 | T1021.002, T1484.001 | T1021.002, T1484.001 |
| real-encryption | 1 | T1489, T1490, T1486, T1529, T1070.004 | T1070.004, T1486, T1489, T1490, T1499.001, T1565.001, T1566.001 | T1070.004, T1486, T1489, T1490, T1529 | T1070.004, T1486, T1489, T1490, T1529 | T1489, T1490, T1486, T1529, T1070.004 |
| real-clear-logs | 1 | T1685.005, T1036.005 | T1027, T1036.001, T1059.003, T1070.001, T1070.004, T1115, T1202 | T1036, T1070.001 | T1036, T1685.005, T1685.006 | T1685.005, T1685.006, T1036 |
| real-help-desk-call | 1 | T1566.004, T1204 | T1021.004, T1036.005, T1071, T1071.001, T1071.004, T1078.001, T1110.003, T1204.002, T1566, T1566.001, T1566.002, T1566.003 | T1021, T1204.001, T1566 | T1021, T1204, T1566 | T1566, T1204, T1021 |
| real-putty-sessions | 1 | T1012 | T1012, T1021.004, T1078, T1087, T1552.001, T1555.003 | T1012, T1552.001 | T1012, T1697 | T1012, T1697 |
