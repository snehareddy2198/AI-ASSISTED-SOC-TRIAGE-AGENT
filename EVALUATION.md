# ThreatSense evaluation | 18 December 2026

The local Llama 3.2 3B model assessed 32 synthetic alerts. Eight benign and eight malicious examples appear in each set. The original set informed development. The second set was written after the prompt and rules were fixed. It includes simulations, disputed activity and less explicit examples. Both sets are synthetic and share the same style. They cannot estimate real-world accuracy.

## Results

| Set | Method | Exact matches | Exact rate | False alarms | Missed as benign | Malicious called suspicious | Uncertain | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Original 16 | Earlier prompt | 6 | 37.5% | 2 | 1 | 7 | 0 | 0 |
| Original 16 | Revised prompt | 13 | 81.25% | 2 | 0 | 1 | 0 | 0 |
| Original 16 | Revised prompt + rules | 14 | 87.5% | 2 | 0 | 0 | 0 | 0 |
| Fresh 16 | Revised prompt | 14 | 87.5% | 1 | 0 | 1 | 0 | 0 |
| Fresh 16 | Revised prompt + rules | 14 | 87.5% | 1 | 0 | 1 | 0 | 0 |
| All 32 | Revised prompt | 27 | 84.38% | 3 | 0 | 2 | 0 | 0 |
| All 32 | Revised prompt + rules | 28 | 87.5% | 3 | 0 | 1 | 0 | 0 |

Exact matches require the expected label. For a malicious event, suspicious raises concern but falls short of an exact match. A false alarm means a benign event received a suspicious or malicious verdict. Uncertain results and failed requests count against exact accuracy. Rules can escalate a verdict and cannot clear an alert. They use the same model responses as the model-only comparison.

The earlier prompt results come from the [previous run](IMPLEMENTATION.md) on the original set. No earlier-prompt baseline exists for the fresh set. The model and rules do not receive the reference label. The confidence column is the model's own estimate. Review source evidence even when the model reports high confidence.

## Individual outcomes

Rows follow the input files in order. Compare the model and combined columns to see the impact of the rules.

### [Original 16](samples/evaluation.json)

| Row | Event | Expected | Model | Model confidence | Combined |
|---:|---|---|---|---:|---|
| 1 | New country sign-in | benign | suspicious | 80% | suspicious |
| 2 | New country sign-in | malicious | malicious | 90% | malicious |
| 3 | Script execution | benign | benign | 80% | benign |
| 4 | Script execution | malicious | malicious | 90% | malicious |
| 5 | Large outbound transfer | benign | benign | 80% | benign |
| 6 | Large outbound transfer | malicious | malicious | 90% | malicious |
| 7 | New administrator assigned | benign | benign | 80% | benign |
| 8 | New administrator assigned | malicious | malicious | 80% | malicious |
| 9 | File modification burst | benign | benign | 80% | benign |
| 10 | File modification burst | malicious | malicious | 90% | malicious |
| 11 | Unexpected forwarding rule | benign | benign | 80% | benign |
| 12 | Unexpected forwarding rule | malicious | suspicious | 80% | malicious |
| 13 | Unusual outbound connections | benign | suspicious | 80% | suspicious |
| 14 | Unusual outbound connections | malicious | malicious | 80% | malicious |
| 15 | API key activity | benign | benign | 80% | benign |
| 16 | API key activity | malicious | malicious | 90% | malicious |

### [Fresh 16](samples/review-set.json)

| Row | Event | Expected | Model | Model confidence | Combined |
|---:|---|---|---|---:|---|
| 1 | New connection | benign | benign | 80% | benign |
| 2 | New connection | malicious | malicious | 80% | malicious |
| 3 | Attachment opened | benign | suspicious | 80% | suspicious |
| 4 | Attachment opened | malicious | malicious | 100% | malicious |
| 5 | Report exported | benign | benign | 80% | benign |
| 6 | Report exported | malicious | suspicious | 80% | suspicious |
| 7 | Password reset | benign | benign | 80% | benign |
| 8 | Password reset | malicious | malicious | 80% | malicious |
| 9 | Outbound transfer | benign | benign | 80% | benign |
| 10 | Outbound transfer | malicious | malicious | 90% | malicious |
| 11 | Repeated alerts | benign | benign | 80% | benign |
| 12 | Repeated alerts | malicious | malicious | 90% | malicious |
| 13 | Repository access | benign | benign | 80% | benign |
| 14 | Repository access | malicious | malicious | 90% | malicious |
| 15 | Executable found | benign | benign | 80% | benign |
| 16 | Executable found | malicious | malicious | 80% | malicious |

## Reproduce the comparison

Start Ollama with llama3.2:3b, then run `npm run evaluate:all`. For independent validation, run `npm run evaluate -- path/to/labels.json` with approved de-identified examples in the same format. Do not include a verdict or reference label in the alert itself. Model output can vary between runs.
