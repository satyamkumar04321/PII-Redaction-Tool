import time
from collections import defaultdict
from pathlib import Path
from docx import Document
from detector import PIIDetector


def extract_document_texts(doc: Document):
    texts = []
    for p in doc.paragraphs:
        if p.text.strip():
            texts.append(p.text.strip())

    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                if cell.text.strip():
                    texts.append(cell.text.strip())
    return texts


def validate_redaction():
    start_time = time.perf_counter()

    input_file = Path("input/Red Herring Prospectus.docx")
    output_file = Path("output/redacted_prospectus.docx")

    if not input_file.exists():
        raise FileNotFoundError(f"Input file not found: {input_file}")
    if not output_file.exists():
        raise FileNotFoundError(
            f"Redacted output file not found: {output_file}"
        )

    # 1. Load documents once
    doc_orig = Document(input_file)
    doc_red = Document(output_file)

    orig_texts = extract_document_texts(doc_orig)
    red_texts = extract_document_texts(doc_red)

    # Normalize redacted text once
    full_redacted_text = "\n".join(red_texts)
    full_redacted_text_lower = full_redacted_text.lower()

    # 2. Run detector ONCE on original document
    detector = PIIDetector()
    orig_detections = []
    orig_unique_pii = set()
    type_occurrence_counts = defaultdict(int)

    for text in orig_texts:
        results = detector.analyze(text)
        for res in results:
            orig_detections.append(res)
            type_occurrence_counts[res["type"]] += 1
            orig_unique_pii.add((res["type"], res["value"].strip()))

    # 3. Efficient string matching against redacted text
    removed_unique_exact = set()
    remaining_unique_exact = set()

    removed_unique_case_insensitive = set()
    remaining_unique_case_insensitive = set()

    for pii_type, orig_val in orig_unique_pii:
        # Exact match
        if orig_val in full_redacted_text:
            remaining_unique_exact.add((pii_type, orig_val))
        else:
            removed_unique_exact.add((pii_type, orig_val))

        # Case-insensitive normalized match
        if orig_val.lower() in full_redacted_text_lower:
            remaining_unique_case_insensitive.add((pii_type, orig_val))
        else:
            removed_unique_case_insensitive.add((pii_type, orig_val))

    # Occurrence-level checking
    total_occurrences = len(orig_detections)
    removed_occurrences_exact = 0
    remaining_occurrences_exact = 0

    removed_occurrences_ci = 0
    remaining_occurrences_ci = 0

    for det in orig_detections:
        val = det["value"].strip()
        if val in full_redacted_text:
            remaining_occurrences_exact += 1
        else:
            removed_occurrences_exact += 1

        if val.lower() in full_redacted_text_lower:
            remaining_occurrences_ci += 1
        else:
            removed_occurrences_ci += 1

    exact_unique_removal_rate = (
        (len(removed_unique_exact) / len(orig_unique_pii) * 100)
        if orig_unique_pii
        else 100.0
    )
    ci_unique_removal_rate = (
        (len(removed_unique_case_insensitive) / len(orig_unique_pii) * 100)
        if orig_unique_pii
        else 100.0
    )

    exact_occ_removal_rate = (
        (removed_occurrences_exact / total_occurrences * 100)
        if total_occurrences
        else 100.0
    )
    ci_occ_removal_rate = (
        (removed_occurrences_ci / total_occurrences * 100)
        if total_occurrences
        else 100.0
    )

    end_time = time.perf_counter()
    validation_runtime = end_time - start_time

    print("=" * 75)
    print("FAST OPTIMIZED ORIGINAL PII REMOVAL VALIDATION REPORT")
    print("=" * 75)

    print(f"Original Input Document        : {input_file.resolve()}")
    print(f"Redacted Output Document       : {output_file.resolve()}")
    print(f"Validation Runtime             : {validation_runtime:.3f} seconds")

    print("\n--- 1. Unique PII Value Removal Summary ---")
    print(f"Total Original Unique PII      : {len(orig_unique_pii)}")
    print(f"Exact Matches Removed          : {len(removed_unique_exact)}")
    print(f"Exact Matches Still Present    : {len(remaining_unique_exact)}")
    print(f"Exact Unique Removal Rate      : {exact_unique_removal_rate:.2f}%")

    print("\n--- 2. Case-Insensitive Normalized Propagation Test ---")
    print(f"Case-Insensitive Removed       : {len(removed_unique_case_insensitive)}")
    print(f"Case-Insensitive Still Present : {len(remaining_unique_case_insensitive)}")
    print(f"Case-Insensitive Removal Rate  : {ci_unique_removal_rate:.2f}%")

    print("\n--- 3. Occurrence-Level Removal Summary ---")
    print(f"Total Original Occurrences     : {total_occurrences}")
    print(f"Occurrences Removed (Exact)    : {removed_occurrences_exact} ({exact_occ_removal_rate:.2f}%)")
    print(f"Occurrences Removed (Case-Ins) : {removed_occurrences_ci} ({ci_occ_removal_rate:.2f}%)")

    print("\n--- 4. Category Breakdown of Original PII Removal ---")
    print(
        f"{'Category':<15} | {'Orig Unique':<12} | {'Exact Removed':<15} | {'Exact Remaining':<16}"
    )
    print("-" * 67)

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

    for t in all_types:
        orig_u = set(val for (tp, val) in orig_unique_pii if tp == t)
        rem_u = set(val for (tp, val) in remaining_unique_exact if tp == t)
        remov_u = orig_u - rem_u
        print(
            f"{t:<15} | {len(orig_u):<12} | {len(remov_u):<15} | {len(rem_u):<16}"
        )

    if remaining_unique_exact:
        print("\n--- Remaining Original PII Values ---")

        for t, val in sorted(remaining_unique_exact):
            print(f"  - [{t}] {repr(val)}")

            for text in orig_texts:
                if val in text:
                    pos = text.find(val)
                    start = max(0, pos - 80)
                    end = min(len(text), pos + len(val) + 80)
                    print(f"      Context: {text[start:end]}")
                    break
    else:
        print(
            "\n[CONFIRMED] 100% of all original detected PII values were successfully removed!"
        )

    print("\n" + "=" * 75)


if __name__ == "__main__":
    validate_redaction()
