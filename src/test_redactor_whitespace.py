from docx import Document
from redactor import DOCXRedactor


def normalize_space(s: str) -> str:
    import re

    return re.sub(r"\s+", " ", s).strip()


def make_paragraph_with_runs(doc, runs_texts):
    p = doc.add_paragraph()
    for t in runs_texts:
        r = p.add_run(t)
    return p


def run_test_case(runs_texts, orig_val):
    doc = Document()
    p = make_paragraph_with_runs(doc, runs_texts)
    redactor = DOCXRedactor()
    from collections import defaultdict
    stats = {"total_replacements": 0, "by_type": defaultdict(int), "unique_pii": set()}

    # simulate detector having found the exact orig_val in this paragraph
    # We call redact_paragraph which runs detector.analyze; to avoid changing
    # detector, we'll monkeypatch detector.analyze to return a single detection
    # for the orig_val at the paragraph-level positions.
    full = p.text
    start = full.find(orig_val)
    if start == -1:
        # try with whitespace-collapsed search
        import re

        pattern = re.sub(r"\s+", r"\\s+", orig_val)
        m = re.search(pattern, full)
        if m:
            start = m.start()
            end = m.end()
        else:
            # cannot find orig in paragraph text
            raise RuntimeError("orig not found in paragraph text: " + repr(full))
    else:
        end = start + len(orig_val)

    # monkeypatch
    class DummyDetector:
        def analyze(self, text):
            return [{"type": "ORGANIZATION", "value": orig_val, "start": start, "end": end}]

    redactor.detector = DummyDetector()

    redactor.redact_paragraph(p, stats)
    result = p.text
    print("Before:", repr(full))
    print("After :", repr(result))
    assert normalize_space(result).find(normalize_space(orig_val)) == -1


if __name__ == "__main__":
    # Case 1
    runs1 = ["KSH", "\t", "Infra Park 4 Private", "\n", "Limited"]
    run_test_case(runs1, "KSH\tInfra Park 4 Private\nLimited")

    # Case 2
    runs2 = ["KSH", "\n", "Distriparks", "\nPrivate Limited"]
    run_test_case(runs2, "KSH\nDistriparks\nPrivate Limited")

    print("All whitespace-tolerant redactor tests passed.")
