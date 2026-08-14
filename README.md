PII-Redaction-Tool
===================

This repository implements a DOCX PII redaction pipeline. It detects common PII categories using a combination of rule-based checks and spaCy NER, then replaces originals with deterministic synthetic values while preserving DOCX run/formatting where possible.

How it works
- `src/detector.py` — detection (spaCy NER + heuristics + regexes).
- `src/replacer.py` — deterministic replacements (Faker-based, seeded) and `replacement_map` tracking.
- `src/redactor.py` — applies replacements run-by-run and paragraph-by-paragraph; includes a narrow cell-level propagation step to handle PII spanning multiple paragraphs inside the same table cell.
- `src/run_redaction.py` — convenience runner to produce `output/redacted_prospectus.docx` from `input/Red Herring Prospectus.docx`.
- `src/validate_redaction.py` — validates that original detected PII values are absent in the redacted output and produces summary statistics.

Design notes
- Paragraph-level detection and run-aware replacement are primary.
- Cell-level propagation is applied only when a PII value is detected at the cell level but not at any single paragraph inside that cell — this avoids mapping inflation and limits replacements only to truly cross-paragraph cases.
- Formatting preservation: the redactor modifies `run.text` only (never assigns `paragraph.text` or `cell.text`), preserving styling and layout.

Quick run (local)
1. Create and activate the venv and install requirements from `requirements.txt`.
2. Run the redaction pipeline:

```powershell
venv\Scripts\activate
python src\run_redaction.py
```

3. Validate the output:

```powershell
python src\validate_redaction.py
```

Files of interest
- input/Red Herring Prospectus.docx — original (do not modify)
- output/redacted_prospectus.docx — redacted output
- output/validation.txt — validation log (UTF-16/Unicode)

Notes / tradeoffs
- Detection combines spaCy NER and regex heuristics; some edge-case company names or shorthand may be missed (recall), and some non-PII tokens may be flagged (precision). The validator reports exact unique values detected in the original document to gauge coverage.
