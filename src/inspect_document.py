import re
from pathlib import Path
from docx import Document


def inspect_docx(file_path: Path):
    doc = Document(file_path)

    num_paragraphs = len(doc.paragraphs)
    num_tables = len(doc.tables)

    total_rows = 0
    total_cells = 0
    table_texts = []

    for table in doc.tables:
        total_rows += len(table.rows)
        for row in table.rows:
            total_cells += len(row.cells)
            for cell in row.cells:
                text = cell.text.strip()
                if text:
                    table_texts.append(text)

    para_texts = [p.text.strip() for p in doc.paragraphs if p.text.strip()]

    all_texts = para_texts + table_texts
    combined_text = "\n".join(all_texts)

    print("=" * 60)
    print("DOCUMENT STRUCTURE SUMMARY")
    print("=" * 60)
    print(f"Total Paragraphs    : {num_paragraphs}")
    print(f"Non-empty Paragraphs: {len(para_texts)}")
    print(f"Total Tables        : {num_tables}")
    print(f"Total Table Rows    : {total_rows}")
    print(f"Total Table Cells   : {total_cells}")
    print(f"Total Text Segments : {len(all_texts)}")

    print("\n" + "=" * 60)
    print("REPRESENTATIVE TEXT SAMPLE (FIRST 5 NON-EMPTY PARAGRAPHS)")
    print("=" * 60)
    for i, sample in enumerate(para_texts[:5], 1):
        print(f"[{i}] {sample[:150]}{'...' if len(sample) > 150 else ''}")

    # Preliminary regex scan for emails, phones, and IPv4
    email_pattern = r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
    phone_pattern = (
        r"(?:\+?\d{1,3}[-.\s]?)?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}"
    )
    ipv4_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"

    emails = re.findall(email_pattern, combined_text)
    raw_phones = re.findall(phone_pattern, combined_text)
    # Filter short numbers matching phone regex by mistake (require at least 7 digits)
    phones = [p for p in raw_phones if len(re.sub(r"\D", "", p)) >= 7]
    ips = re.findall(ipv4_pattern, combined_text)

    def mask_email(email):
        parts = email.split("@")
        if len(parts[0]) > 2:
            masked_local = parts[0][:2] + "*" * (len(parts[0]) - 2)
        else:
            masked_local = parts[0][0] + "*"
        return f"{masked_local}@{parts[1]}"

    def mask_phone(phone):
        digits = re.sub(r"\D", "", phone)
        if len(digits) > 4:
            return phone[:-4] + "****"
        return "****"

    def mask_ip(ip):
        parts = ip.split(".")
        return f"{parts[0]}.{parts[1]}.*.*"

    print("\n" + "=" * 60)
    print("PRELIMINARY PII REGEX SCAN RESULTS")
    print("=" * 60)
    print(f"Email Addresses Found      : {len(emails)}")
    if emails:
        unique_emails = list(dict.fromkeys(emails))
        print(
            "  Sample Masked Emails     :",
            [mask_email(e) for e in unique_emails[:3]],
        )

    print(f"Phone-like Patterns Found  : {len(phones)}")
    if phones:
        unique_phones = list(dict.fromkeys(phones))
        print(
            "  Sample Masked Phones     :",
            [mask_phone(p) for p in unique_phones[:3]],
        )

    print(f"IPv4 Addresses Found       : {len(ips)}")
    if ips:
        unique_ips = list(dict.fromkeys(ips))
        print(
            "  Sample Masked IPs        :",
            [mask_ip(ip) for ip in unique_ips[:3]],
        )


if __name__ == "__main__":
    docx_path = Path("input/Red Herring Prospectus.docx")
    if not docx_path.exists():
        print(f"Error: {docx_path} not found.")
    else:
        inspect_docx(docx_path)
