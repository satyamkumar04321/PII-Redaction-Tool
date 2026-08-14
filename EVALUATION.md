Evaluation and metrics
======================

This project includes a validator `src/validate_redaction.py` which:

- Runs the detector once on the original document to enumerate all original PII values and occurrences.
- Scans the redacted output and reports how many original unique PII values and occurrences remain (exact and case-insensitive matching).

Suggested evaluation steps
1. Run the redaction pipeline once:

```powershell
python src\run_redaction.py
```

2. Run the validator:

```powershell
python src\validate_redaction.py
```

3. Parse the validator output in `output/validation.txt` (UTF-16). The validator prints counts for:

- Total Original Unique PII
- Exact Matches Removed
- Exact Matches Still Present
- Exact Unique Removal Rate
- Case-Insensitive rates
- Occurrence-level removal

Computing precision/recall
- The validator reports removal rates (recall of redaction relative to detected originals). True precision requires manual review of replacements to count false positives (non-PII that were redacted). For a proxy precision metric you can compare the number of replacements performed vs. number of original occurrences. Beware this is only an approximate metric.

Limitations
- The validator measures removal of originally-detected PII values. If the detector misses a PII value, the validator cannot measure that missed case.
