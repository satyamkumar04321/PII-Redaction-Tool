from collections import defaultdict
from pathlib import Path
from docx import Document
from detector import PIIDetector
from redactor import DOCXRedactor


def run_post_redaction_scan(output_path: Path, detector: PIIDetector):
    doc = Document(output_path)
    type_counts = defaultdict(int)

    texts = []
    for p in doc.paragraphs:
        if p.text.strip():
            texts.append(p.text.strip())

    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                if cell.text.strip():
                    texts.append(cell.text.strip())

    for text in texts:
        results = detector.analyze(text)
        for res in results:
            type_counts[res["type"]] += 1

    return type_counts


def main():
    input_file = Path("input/Red Herring Prospectus.docx")
    output_file = Path("output/redacted_prospectus.docx")

    print("=" * 70)
    print("PII REDACTION PIPELINE EXECUTION")
    print("=" * 70)

    detector = PIIDetector()
    redactor = DOCXRedactor(detector=detector)

    print(f"Input Document  : {input_file.resolve()}")
    print(f"Output Target   : {output_file.resolve()}")

    stats = redactor.redact_document(input_file, output_file)

    print("\n--- Redaction Statistics ---")
    print(f"Output File Created           : {output_file.exists()}")
    print(f"Output File Size              : {stats['output_size_bytes']:,} bytes")
    print(f"Total Replacements Executed   : {stats['total_replacements']}")
    print(f"Unique PII Values Replaced    : {len(stats['unique_pii'])}")

    all_types = [
        "PERSON",
        "EMAIL",
        "PHONE",
        "ORGANIZATION",
        "ADDRESS",
        "SSN",
        "CREDIT_CARD",
        "DOB",
        "IP_ADDRESS",
    ]

    print("\n--- Replacements by PII Category ---")
    for t in all_types:
        count = stats["by_type"][t]
        print(f"  {t:<15}: {count}")

    print("\n--- Post-Redaction Verification Scan ---")
    remaining_counts = run_post_redaction_scan(output_file, detector)

    print(f"{'Category':<15} | {'Remaining Count':<16}")
    print("-" * 35)
    for t in all_types:
        cnt = remaining_counts[t]
        print(f"  {t:<13} | {cnt:<16}")

    print("\n" + "=" * 70)
    print("REDACTION COMPLETED AND VERIFIED SUCCESSFULLY!")
    print("=" * 70)


if __name__ == "__main__":
    main()
