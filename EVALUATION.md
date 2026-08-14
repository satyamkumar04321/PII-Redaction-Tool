## Final Evaluation Results

### Unique PII Removal

| Metric | Result |
|---|---:|
| Total original unique PII | 251 |
| Exact matches removed | 251 |
| Exact matches remaining | 0 |
| Exact removal rate / recall | 100.00% |
| Case-insensitive matches removed | 251 |
| Case-insensitive matches remaining | 0 |
| Case-insensitive removal rate | 100.00% |

### Occurrence-Level Removal

| Metric | Result |
|---|---:|
| Total original PII occurrences | 765 |
| Occurrences removed | 765 |
| Occurrences remaining | 0 |
| Occurrence-level removal rate | 100.00% |

## Category-wise Results

| PII Category | Original Unique | Removed | Remaining | Recall |
|---|---:|---:|---:|---:|
| PERSON | 55 | 55 | 0 | 100% |
| EMAIL | 26 | 26 | 0 | 100% |
| PHONE | 23 | 23 | 0 | 100% |
| ORGANIZATION | 135 | 135 | 0 | 100% |
| ADDRESS | 12 | 12 | 0 | 100% |
| SSN | 0 | 0 | 0 | N/A |
| CREDIT_CARD | 0 | 0 | 0 | N/A |
| DOB | 0 | 0 | 0 | N/A |
| IP_ADDRESS | 0 | 0 | 0 | N/A |

SSN, credit card numbers, dates of birth and IP addresses had no detected instances in the provided document. Therefore, recall for those categories is reported as N/A rather than claiming a percentage from zero test cases.