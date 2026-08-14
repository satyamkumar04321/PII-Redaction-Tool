import re
from collections import defaultdict
from pathlib import Path
from docx import Document
from detector import PIIDetector


def mask_value(val: str, pii_type: str) -> str:
    val = val.strip()
    if pii_type == "EMAIL":
        parts = val.split("@")
        return (
            f"{parts[0][:2]}***@{parts[1]}"
            if len(parts[0]) > 2
            else f"***@{parts[1]}"
        )
    elif pii_type in ("PHONE", "CREDIT_CARD", "SSN"):
        return (
            val[:3] + "*" * (len(val) - 5) + val[-2:]
            if len(val) > 5
            else "*****"
        )
    elif pii_type == "PERSON":
        words = val.split()
        return " ".join([w[0] + "*" * (len(w) - 1) for w in words])
    elif pii_type == "ORGANIZATION":
        return val[:4] + "..." + val[-4:] if len(val) > 8 else val[:2] + "..."
    elif pii_type == "ADDRESS":
        return (
            val[:15] + "..." + val[-15:] if len(val) > 30 else val[:10] + "..."
        )
    elif pii_type == "IP_ADDRESS":
        parts = val.split(".")
        return f"{parts[0]}.{parts[1]}.*.*"
    return val[:2] + "*****"


def test_on_docx(docx_path: Path):
    doc = Document(docx_path)
    detector = PIIDetector()

    texts = []
    for p in doc.paragraphs:
        if p.text.strip():
            texts.append(p.text.strip())

    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                if cell.text.strip():
                    texts.append(cell.text.strip())

    type_total_counts = defaultdict(int)
    unique_values_by_type = defaultdict(set)
    source_counts = defaultdict(int)
    samples_by_type = defaultdict(list)

    for text in texts:
        results = detector.analyze(text)
        for res in results:
            t = res["type"]
            val = res["value"]
            src = res["source"]

            type_total_counts[t] += 1
            unique_values_by_type[t].add(val)
            source_counts[src] += 1

            masked_val = mask_value(val, t)
            if not any(s[0] == masked_val for s in samples_by_type[t]):
                samples_by_type[t].append((masked_val, src))

    print("=" * 70)
    print("FINAL HIGH-PRECISION DETECTOR BENCHMARK")
    print("=" * 70)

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

    print("\n--- Detections by Category (Total vs Unique) ---")
    print(f"{'Category':<15} | {'Total Count':<12} | {'Unique Values':<14}")
    print("-" * 47)
    for pii_type in all_types:
        total = type_total_counts[pii_type]
        unique_cnt = len(unique_values_by_type[pii_type])
        print(f"{pii_type:<15} | {total:<12} | {unique_cnt:<14}")

    print("\n--- Detections by Source ---")
    for src, count in source_counts.items():
        print(f"{src:<15}: {count}")

    print("\n--- ADDRESS Filter Diagnostics ---")
    print(
        f"ADDRESS candidates rejected (Date/Legal context) : {detector.rejected_address_date_legal_count}"
    )

    print("\n--- Masked ORGANIZATION Examples (10 Samples) ---")
    org_samples = samples_by_type["ORGANIZATION"]
    for idx, (masked_val, src) in enumerate(org_samples[:10], 1):
        print(f"{idx:2d}. Value: {masked_val} (Source: {src})")

    print("\n--- Masked ADDRESS Examples (10 Samples) ---")
    addr_samples = samples_by_type["ADDRESS"]
    if addr_samples:
        for idx, (masked_val, src) in enumerate(addr_samples[:10], 1):
            print(f"{idx:2d}. Value: {masked_val} (Source: {src})")
    else:
        print("  None detected")


if __name__ == "__main__":
    file_path = Path("input/Red Herring Prospectus.docx")
    if file_path.exists():
        test_on_docx(file_path)
    else:
        print(f"File not found: {file_path}")
