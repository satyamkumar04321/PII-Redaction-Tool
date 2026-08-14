import hashlib
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict
from docx import Document
from detector import PIIDetector
from replacer import PIIReplacer


def calculate_file_hash(filepath: Path) -> str:
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(8192):
            sha256.update(chunk)
    return sha256.hexdigest()


class DOCXRedactor:
    def __init__(
        self, detector: PIIDetector = None, replacer: PIIReplacer = None
    ):
        self.detector = detector or PIIDetector()
        self.replacer = replacer or PIIReplacer(seed=42)

    def redact_paragraph(self, p, stats: Dict[str, Any]):
        full_text = p.text
        if not full_text.strip():
            return

        detections = self.detector.analyze(full_text)
        if not detections:
            return

        # Sort detections in reverse order by start pos descending to safely mutate text & runs
        for det in reversed(detections):
            pii_type = det["type"]
            orig_val = det["value"]
            start, end = det["start"], det["end"]

            replacement = self.replacer.get_or_create_replacement(
                pii_type, orig_val
            )

            stats["total_replacements"] += 1
            stats["by_type"][pii_type] += 1
            stats["unique_pii"].add((pii_type, orig_val))

            runs = p.runs
            # If there are no runs, fall back to replacing paragraph text
            if not runs:
                p.text = full_text[:start] + replacement + full_text[end:]
                full_text = p.text
                continue

            # Try to build a tolerant character->(run,offset) mapping so
            # we can map paragraph-level char positions back to runs even
            # when whitespace differs (tabs/newlines). Treat any
            # whitespace as equivalent during alignment.
            def build_tolerant_char_map(runs, full_text):
                char_map = []
                ri = 0
                oi = 0
                for i in range(len(full_text)):
                    # advance to next run if needed
                    while ri < len(runs) and oi >= len(runs[ri].text):
                        ri += 1
                        oi = 0
                    if ri >= len(runs):
                        return None
                    a = full_text[i]
                    b = runs[ri].text[oi] if oi < len(runs[ri].text) else None
                    if b is None:
                        return None
                    if a == b or (a.isspace() and b.isspace()):
                        char_map.append((ri, oi))
                        oi += 1
                        continue
                    # attempt to advance to next run if current run's char doesn't match
                    if ri + 1 < len(runs):
                        # lookahead to next run start
                        if len(runs[ri + 1].text) > 0:
                            b2 = runs[ri + 1].text[0]
                            if a == b2 or (a.isspace() and b2.isspace()):
                                ri += 1
                                oi = 1
                                char_map.append((ri, 0))
                                continue
                    return None

            char_map = []
            tm = build_tolerant_char_map(runs, full_text)
            if tm is not None:
                char_map = tm
            else:
                # fallback: compute run bounds by lengths
                char_map = []
                for ri, r in enumerate(runs):
                    for oi, _ch in enumerate(r.text):
                        char_map.append((ri, oi))

            # If char_map length doesn't match full_text length, fall back
            # to the previous run-boundary logic to avoid corrupting text.
            if len(char_map) != len(full_text):
                # Try a whitespace-tolerant match across runs: remove all
                # whitespace when comparing and locate the sequence in run
                # character stream. This handles cases where paragraph.text
                # contains tabs/newlines not present identically in runs.
                def find_span_in_runs_ignoring_whitespace(runs, orig):
                    target = "".join(ch for ch in orig if not ch.isspace())
                    if not target:
                        return None
                    flat = []  # list of (ch, run_index, offset)
                    for ri, r in enumerate(runs):
                        for oi, ch in enumerate(r.text):
                            flat.append((ch, ri, oi))

                    # only non-whitespace positions
                    nonws = [(ch, ri, oi) for (ch, ri, oi) in flat if not ch.isspace()]
                    targ_len = len(target)
                    for i in range(0, len(nonws) - targ_len + 1):
                        if "".join(ch for ch, _, _ in nonws[i : i + targ_len]) == target:
                            start_ch, start_run, start_off = nonws[i]
                            end_ch, end_run, end_off = nonws[i + targ_len - 1]
                            return (start_run, start_off, end_run, end_off)
                    return None

                span = find_span_in_runs_ignoring_whitespace(runs, full_text[start:end])
                if span is not None:
                    s_run, s_off, e_run, e_off = span
                    if s_run == e_run:
                        r = runs[s_run]
                        r.text = r.text[:s_off] + replacement + r.text[e_off + 1 :]
                    else:
                        first_r = runs[s_run]
                        first_r.text = first_r.text[:s_off] + replacement
                        for ri in range(s_run + 1, e_run):
                            runs[ri].text = ""
                        last_r = runs[e_run]
                        last_r.text = last_r.text[e_off + 1 :]
                    full_text = p.text
                    continue

                # fallback: compute run bounds by lengths (previous behavior)
                run_bounds = []
                curr = 0
                for r in runs:
                    r_len = len(r.text)
                    run_bounds.append((curr, curr + r_len, r))
                    curr += r_len

                affected = []
                for idx, (r_start, r_end, r) in enumerate(run_bounds):
                    if max(start, r_start) < min(end, r_end):
                        affected.append((idx, r_start, r_end, r))

                if not affected:
                    continue

                if len(affected) == 1:
                    idx, r_start, r_end, r = affected[0]
                    local_start = start - r_start
                    local_end = end - r_start
                    r.text = r.text[:local_start] + replacement + r.text[local_end:]
                else:
                    first_idx, first_r_start, first_r_end, first_r = affected[0]
                    last_idx, last_r_start, last_r_end, last_r = affected[-1]

                    first_local_start = start - first_r_start
                    first_r.text = first_r.text[:first_local_start] + replacement

                    for mid_idx in range(first_idx + 1, last_idx):
                        run_bounds[mid_idx][2].text = ""

                    last_local_end = end - last_r_start
                    last_r.text = last_r.text[last_local_end:]

                full_text = p.text
                continue

            # Map span to run/offset pairs
            start_run, start_off = char_map[start]
            end_run, end_off = char_map[end - 1]

            # If the PII lives entirely inside a single run
            if start_run == end_run:
                r = runs[start_run]
                r.text = r.text[:start_off] + replacement + r.text[end_off + 1 :]
            else:
                # Update first run (keep text before PII)
                first_r = runs[start_run]
                first_r.text = first_r.text[:start_off] + replacement

                # Clear intermediate runs
                for ri in range(start_run + 1, end_run):
                    runs[ri].text = ""

                # Update last run (keep text after PII)
                last_r = runs[end_run]
                last_r.text = last_r.text[end_off + 1 :]

            full_text = p.text

    def apply_document_wide_propagation(
        self, doc: Document, stats: Dict[str, Any]
    ):

        # Narrow pre-population: only register cell-level detections that
        # cannot be found inside any single paragraph (i.e., truly span
        # multiple paragraphs/runs). This avoids creating broad mappings
        # for values that paragraph-level processing would already handle.
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    cell_text = cell.text
                    if not cell_text or not cell_text.strip():
                        continue
                    try:
                        dets = self.detector.analyze(cell_text)
                    except Exception:
                        dets = []
                    if not dets:
                        continue
                    # Precompute paragraph-level detected originals for quick membership
                    para_values = set()
                    for p in cell.paragraphs:
                        try:
                            pd = self.detector.analyze(p.text)
                        except Exception:
                            pd = []
                        for d in pd:
                            para_values.add((d["type"], d["value"].strip()))

                    for det in dets:
                        key = (det["type"], det["value"].strip())
                        # If any paragraph already produced this exact original
                        # we don't need to pre-populate; otherwise register it
                        # so cell-level propagation can find and apply it.
                        if key in para_values:
                            continue
                        if key not in self.replacer.replacement_map:
                            self.replacer.get_or_create_replacement(det["type"], det["value"])

        # Build list of known PII values (longer first)
        known_items = [k for k in self.replacer.replacement_map.keys()]
        known_items.sort(key=lambda k: len(k[1]), reverse=True)

        # Treat common non-standard space chars as whitespace too
        extra_ws = {"\u00A0", "\u200B", "\u202F", "\u00AD"}
        def is_ws(ch: str) -> bool:
            return ch.isspace() or ch in extra_ws

        # Helper to create whitespace-insensitive pattern for an original value
        ws_class = r"[\s\u00A0\u200B\u202F\u00AD]+"
        def make_pat(orig: str) -> str:
            parts = [re.escape(p) for p in re.split(ws_class, orig) if p]
            if not parts:
                return ""
            return r"(?:" + ws_class.join(parts) + r")"

        def normalize_space(s: str) -> str:
            out_chars = []
            prev_ws = False
            for ch in s:
                if is_ws(ch):
                    if not prev_ws:
                        out_chars.append(" ")
                        prev_ws = True
                else:
                    out_chars.append(ch)
                    prev_ws = False
            return "".join(out_chars).strip().lower()

        # Build alternation pattern once (skip very short tokens)
        alts = [make_pat(orig) for (pii_type, orig) in known_items if len(orig) >= 3]
        if not alts:
            return
        combined_pattern = re.compile(r"\b(?:" + r"|".join(alts) + r")\b", re.IGNORECASE)

        # lookup by normalized (collapsed whitespace) lowercase original
        lookup = {normalize_space(orig): (pii_type, orig) for (pii_type, orig) in known_items}

        def process_text_propagation(p):
            txt = p.text
            if not txt or not txt.strip():
                return

            # Find all matches in the paragraph text once
            matches = list(combined_pattern.finditer(txt))
            if not matches:
                return

            runs = p.runs
            # If no runs, safe to replace paragraph text directly
            if not runs:
                new_txt = combined_pattern.sub(
                    lambda m: self.replacer.get_or_create_replacement(
                        lookup[m.group(0).lower()][0], lookup[m.group(0).lower()][1]
                    ),
                    txt,
                )
                if new_txt != txt:
                    p.text = new_txt
                    stats["total_replacements"] += len(matches)
                return

            # Process matches in reverse order so earlier replacements don't shift later indices
            for m in reversed(matches):
                start, end = m.start(), m.end()
                matched = m.group(0)
                key = re.sub(r"\s+", " ", matched).strip().lower()
                if key not in lookup:
                    continue
                pii_type, orig_val = lookup[key]
                repl = self.replacer.get_or_create_replacement(pii_type, orig_val)

                # Build a tolerant character->(run_index, offset) map so we can
                # map paragraph-level positions back to runs even when runs
                # contain differing whitespace (tabs/newlines). Treat any
                # whitespace as equivalent during alignment.
                def build_tolerant_char_map(runs, text):
                    char_map = []
                    ri = 0
                    oi = 0
                    for i in range(len(text)):
                        while ri < len(runs) and oi >= len(runs[ri].text):
                            ri += 1
                            oi = 0
                        if ri >= len(runs):
                            return None
                        a = text[i]
                        b = runs[ri].text[oi] if oi < len(runs[ri].text) else None
                        if b is None:
                            return None
                        if a == b or (is_ws(a) and is_ws(b)):
                            char_map.append((ri, oi))
                            oi += 1
                            continue
                        if ri + 1 < len(runs) and len(runs[ri + 1].text) > 0:
                            b2 = runs[ri + 1].text[0]
                            if a == b2 or (is_ws(a) and is_ws(b2)):
                                ri += 1
                                oi = 1
                                char_map.append((ri, 0))
                                continue
                        return None

                tm = build_tolerant_char_map(runs, txt)
                if tm is not None:
                    char_map = tm
                else:
                    char_map = []
                    for ri, r in enumerate(runs):
                        for oi, _ch in enumerate(r.text):
                            char_map.append((ri, oi))

                # If mapping doesn't align with paragraph text, skip this match
                if len(char_map) != len(txt):
                    # Try a cross-run whitespace-insensitive match first
                    def find_span_in_runs_ignoring_whitespace(runs, orig):
                        target = "".join(ch for ch in orig if not is_ws(ch))
                        if not target:
                            return None
                        flat = []
                        for ri, r in enumerate(runs):
                            for oi, ch in enumerate(r.text):
                                flat.append((ch, ri, oi))
                        nonws = [(ch, ri, oi) for (ch, ri, oi) in flat if not is_ws(ch)]
                        tlen = len(target)
                        for i in range(0, len(nonws) - tlen + 1):
                            if "".join(ch for ch, _, _ in nonws[i : i + tlen]) == target:
                                start_ch, start_run, start_off = nonws[i]
                                end_ch, end_run, end_off = nonws[i + tlen - 1]
                                return (start_run, start_off, end_run, end_off)
                        return None

                    span = find_span_in_runs_ignoring_whitespace(runs, matched)
                    if span is not None:
                        s_run, s_off, e_run, e_off = span
                        if s_run == e_run:
                            r = runs[s_run]
                            r.text = r.text[:s_off] + repl + r.text[e_off + 1 :]
                        else:
                            first_r = runs[s_run]
                            first_r.text = first_r.text[:s_off] + repl
                            for ri in range(s_run + 1, e_run):
                                runs[ri].text = ""
                            last_r = runs[e_run]
                            last_r.text = last_r.text[e_off + 1 :]

                        stats["total_replacements"] += 1
                    if "KSH" in orig:
                        print("DEBUG AFTER", repr(orig), repr(s_run.text), repr(e_run.text))
                        stats["by_type"][pii_type] += 1
                        stats["unique_pii"].add((pii_type, orig_val))
                        txt = "".join(r.text for r in runs)
                        continue

                    # fallback: try replacing within runs individually (cheaper than p.text loops)
                    pattern = re.compile(r"\b" + make_pat(orig_val) + r"\b", re.IGNORECASE)
                    replaced = False
                    for r in runs:
                        if pattern.search(r.text):
                            r.text = pattern.sub(repl, r.text)
                            replaced = True
                            stats["total_replacements"] += 1
                    if replaced:
                        # refresh txt for any subsequent matches
                        txt = "".join(r.text for r in runs)
                    continue

                start_run, start_off = char_map[start]
                end_run, end_off = char_map[end - 1]

                if start_run == end_run:
                    r = runs[start_run]
                    r.text = r.text[:start_off] + repl + r.text[end_off + 1 :]
                else:
                    first_r = runs[start_run]
                    first_r.text = first_r.text[:start_off] + repl
                    for ri in range(start_run + 1, end_run):
                        runs[ri].text = ""
                    last_r = runs[end_run]
                    last_r.text = last_r.text[end_off + 1 :]

                stats["total_replacements"] += 1
                stats["by_type"][pii_type] += 1
                stats["unique_pii"].add((pii_type, orig_val))

                # refresh txt for any subsequent matches
                txt = "".join(r.text for r in runs)

        # Process document paragraphs and table cell paragraphs
        for p in doc.paragraphs:
            process_text_propagation(p)

        # Track processed underlying cell elements to avoid duplicate edits
        processed_cells = set()

        def process_cell_propagation(cell):
            # Avoid processing the same underlying cell (merged cells)
            # Use the underlying XML cell element itself as the identity key.
            # Using id(cell._tc) is unsafe because python-docx may create short-lived
            # proxy objects; Python can reuse their ids for different cells, causing
            # legitimate cells to be skipped during propagation.
            try:
                cell_key = cell._tc
            except Exception:
                cell_key = cell
            if cell_key in processed_cells:
                return
            processed_cells.add(cell_key)

            # Build ordered run list across paragraphs and a full-text char map
            runs_ordered = []  # list of run objects in order
            char_map = []  # list of (ch, para_idx, run_idx_in_para, run_obj, char_offset)
            for p_idx, p in enumerate(cell.paragraphs):
                for r_idx, r in enumerate(p.runs):
                    runs_ordered.append((p_idx, r_idx, r))
                    for oi, ch in enumerate(r.text):
                        char_map.append((ch, p_idx, r_idx, r, oi))
                # represent paragraph boundary as a whitespace char (to be ignored in non-ws matching)
                # but still map it to a pseudo-position with no run (None)
                # Use a single space so normalization treats boundaries consistently
                char_map.append(("\n", p_idx, None, None, None))

            if not char_map:
                return

            # Build non-whitespace sequence and mapping to full-text indices
            nonws_chars = []  # list of (ch_lower, full_index)
            for idx, (ch, *rest) in enumerate(char_map):
                if not is_ws(ch):
                    nonws_chars.append((ch.lower(), idx))
            if not nonws_chars:
                return
            nonws_str = "".join(ch for ch, _ in nonws_chars)

            # For efficiency create lower-case once
            nonws_str_lower = nonws_str.lower()

            # For each known PII, search its whitespace-insensitive (non-ws) form in the cell
            for (pii_type, orig) in known_items:
                # skip tiny originals
                if len(orig) < 3:
                    continue
                target = "".join(ch for ch in orig if not is_ws(ch)).lower()
                if not target:
                    continue
                start_pos = 0
                while True:
                    pos = nonws_str_lower.find(target, start_pos)
                    if pos == -1:
                        break

                    # Map nonws indices to full-text char indices
                    full_start_idx = nonws_chars[pos][1]
                    full_end_idx = nonws_chars[pos + len(target) - 1][1]

                    # Map full indices to run positions (skip paragraph-boundary pseudo entries)
                    # Find first real run char at or before full_start_idx
                    s_ch, s_pidx, s_ridx, s_run, s_off = char_map[full_start_idx]
                    # If this entry is a paragraph-boundary placeholder, move forward to next real char
                    if s_run is None:
                        # advance until find real run
                        i = full_start_idx + 1
                        while i < len(char_map) and char_map[i][3] is None:
                            i += 1
                        if i >= len(char_map):
                            break
                        s_ch, s_pidx, s_ridx, s_run, s_off = char_map[i]

                    e_ch, e_pidx, e_ridx, e_run, e_off = char_map[full_end_idx]
                    if e_run is None:
                        # move backwards to previous real char
                        i = full_end_idx - 1
                        while i >= 0 and char_map[i][3] is None:
                            i -= 1
                        if i < 0:
                            break
                        e_ch, e_pidx, e_ridx, e_run, e_off = char_map[i]

                    # Now determine global run indices in runs_ordered for start and end runs
                    # Build a mapping from run object to global index
                    run_to_global = {r_obj: idx for idx, (_p, _ri, r_obj) in enumerate(runs_ordered)}
                    if s_run not in run_to_global or e_run not in run_to_global:
                        # Unexpected; skip this match
                        start_pos = pos + 1
                        continue

                    s_global = run_to_global[s_run]
                    e_global = run_to_global[e_run]

                    # Perform replacement across runs from s_global..e_global
                    repl = self.replacer.get_or_create_replacement(pii_type, orig)
                    if "KSH" in orig:
                        print("DEBUG MATCH", repr(orig), s_pidx, s_ridx, e_pidx, e_ridx, s_global, e_global, repr(repl))

                    if s_global == e_global:
                        r_obj = runs_ordered[s_global][2]
                        # replace inclusive s_off..e_off
                        r_obj.text = r_obj.text[:s_off] + repl + r_obj.text[e_off + 1 :]
                    else:
                        first_run = runs_ordered[s_global][2]
                        last_run = runs_ordered[e_global][2]
                        first_run.text = first_run.text[:s_off] + repl
                        # clear middle runs
                        for gi in range(s_global + 1, e_global):
                            runs_ordered[gi][2].text = ""
                        # truncate last run keeping text after e_off
                        last_run.text = last_run.text[e_off + 1 :]

                    stats["total_replacements"] += 1
                    stats["by_type"][pii_type] += 1
                    stats["unique_pii"].add((pii_type, orig))

                    # Mark matched portion in nonws_str_lower so we don't find overlapping matches
                    nonws_str_lower = (
                        nonws_str_lower[:pos]
                        + ("\0" * len(target))
                        + nonws_str_lower[pos + len(target) :]
                    )
                    start_pos = pos + len(target)

        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    # First attempt cell-level propagation to catch multi-paragraph PII
                    process_cell_propagation(cell)
                    # Then continue with per-paragraph propagation (existing behavior)
                    for p in cell.paragraphs:
                        process_text_propagation(p)

    def redact_document(
        self, input_path: Path, output_path: Path
    ) -> Dict[str, Any]:
        input_path = Path(input_path).resolve()
        output_path = Path(output_path).resolve()

        if not input_path.exists():
            raise FileNotFoundError(f"Input file not found: {input_path}")

        if input_path == output_path:
            raise ValueError("Input and output paths must be different!")

        output_path.parent.mkdir(parents=True, exist_ok=True)

        initial_hash = calculate_file_hash(input_path)

        doc = Document(input_path)

        stats = {
            "total_replacements": 0,
            "by_type": defaultdict(int),
            "unique_pii": set(),
            "input_path": str(input_path),
            "output_path": str(output_path),
        }

        # 1. Primary run-level redaction for normal document paragraphs
        for p in doc.paragraphs:
            self.redact_paragraph(p, stats)

        # 2. Primary run-level redaction for table cell paragraphs
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    for p in cell.paragraphs:
                        self.redact_paragraph(p, stats)

        # 3. Document-wide PII entity propagation sweep for complete coverage
        self.apply_document_wide_propagation(doc, stats)

        # Save output redacted document
        doc.save(output_path)

        # Safety verification: verify original input file hash remains identical
        final_hash = calculate_file_hash(input_path)
        if initial_hash != final_hash:
            raise RuntimeError(
                "CRITICAL ERROR: Original input file hash changed during redaction!"
            )

        stats["output_size_bytes"] = output_path.stat().st_size
        return stats
