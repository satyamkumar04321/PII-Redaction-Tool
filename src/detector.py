import re
from typing import Any, Dict, List
import phonenumbers
import spacy


def is_luhn_valid(number_str: str) -> bool:
    digits = [int(d) for d in number_str if d.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for idx, d in enumerate(reverse_digits):
        if idx % 2 == 1:
            d_double = d * 2
            checksum += d_double - 9 if d_double > 9 else d_double
        else:
            checksum += d
    return checksum % 10 == 0


CORPORATE_DESIGNATORS = [
    "private limited",
    "pvt ltd",
    "pvt. ltd.",
    "limited",
    "ltd",
    "llp",
    "corporation",
    "corp",
    "inc.",
    "inc",
    "technologies",
    "industries",
    "securities",
    "motors",
    "bank",
    "financial services",
    "holdings",
    "trust",
    "partners",
    "associates",
]

GENERIC_ORG_DENYLIST = {
    "key management",
    "notional capital",
    "ebi capital",
    "wealth management",
    "capital expenditure",
    "working capital",
    "authorized capital",
    "paid-up capital",
    "paid up capital",
    "share capital",
    "issued capital",
    "subscribed capital",
    "bank balances",
    "group entities",
    "corporate office",
    "registered office",
    "our company",
    "the company",
    "this company",
    "promoter company",
    "holding company",
    "subsidiary company",
    "group company",
    "company",
    "management",
    "directors",
    "key management personnel",
    "companies act",
    "sebi regulations",
    "sebi icdr regulations",
    "equity shares",
    "fresh issue",
    "offer for sale",
    "the offer for sale",
    "net proceeds",
    "objects of the offer",
    "table of contents",
    "risk factors",
    "general information",
    "capital structure",
    "red herring prospectus",
    "draft red herring prospectus",
    "prospectus",
    "summary of prospectus",
    "the offer",
    "offer price",
    "the offer price",
    "anchor investor",
    "anchor investors",
    "qib portion",
    "retail portion",
    "non-institutional portion",
    "promoter group",
    "promoters",
    "board of directors",
    "board",
    "statutory auditors",
    "lead manager",
    "brlms",
    "brlm",
    "registrar",
    "not applicable",
    "capital reserve",
    "proposed capital expenditure",
}

GENERIC_PERSON_DENYLIST = {
    "offer",
    "promoters",
    "directors",
    "email",
    "supa facility",
    "pre-offer",
    "baner",
    "upi bidders",
    "bandra east",
    "bandra east mumbai",
    "bandra kurla complex",
    "kanjurmarg",
    "mutual funds",
    "bid",
    "bid price",
    "cutoff price",
    "cut off price",
    "cap price",
    "floor price",
    "price band",
    "issue size",
    "selling shareholder",
    "key managerial personnel",
    "company secretary",
    "compliance officer",
    "managing director",
    "executive director",
    "independent director",
    "whole-time director",
    "chairman",
    "chief financial officer",
    "statutory auditor",
    "table of contents",
    "red herring",
    "prospectus",
    "reference rate",
    "share transfer agents",
    "registered office",
    "corporate office",
    "member",
    "members",
    "shareholders",
    "investors",
    "equity shares",
    "fresh issue",
    "net proceeds",
    "listing sebi bhavan",
    "sancheti hospital shivajinagar",
    "cherag gyara website",
    "sharmila joshi website",
    "bid amount",
    "iso 14001:2015",
    "iso 45001:2018",
    "iso 9001:2015",
    "eric bacha/",
    "jadhav/ tushar gavankar",
    "kishan rastogi/abhijit diwan",
    "chakan taluka - khed",
    "kubera chambers opp",
}

ADDRESS_STRUCTURAL_KEYWORDS = [
    "road",
    "street",
    "marg",
    "lane",
    "building",
    "tower",
    "floor",
    "wing",
    "block",
    "flat",
    "plot",
    "survey",
    "gat",
    "house",
    "village",
    "taluka",
    "district",
    "complex",
    "chambers",
    "estate",
    "industrial area",
    "society",
    "colony",
    "nagar",
    "bhavan",
    "park",
    "expressway",
    "highway",
]

REJECT_ADDRESS_CONTEXT_RE = re.compile(
    r"\b(?:incorporated\s+on|incorporated\s+under|established\s+in|enacted\s+in|act,?\s*\d{4}|dated|year\s+ended|financial\s+year|fiscal\s+year|period\s+ended|pursuant\s+to|section|regulation)\b",
    re.IGNORECASE,
)


class PIIDetector:
    def __init__(self, spacy_model: str = "en_core_web_sm"):
        self.nlp = spacy.load(spacy_model)
        self.rejected_address_date_legal_count = 0

    def detect_emails(self, text: str) -> List[Dict[str, Any]]:
        results = []
        pattern = r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
        for match in re.finditer(pattern, text):
            results.append({
                "type": "EMAIL",
                "value": match.group(0),
                "start": match.start(),
                "end": match.end(),
                "source": "regex",
            })
        return results

    def detect_ips(self, text: str) -> List[Dict[str, Any]]:
        results = []
        pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
        for match in re.finditer(pattern, text):
            val = match.group(0)
            octets = val.split(".")
            if all(0 <= int(o) <= 255 for o in octets):
                results.append({
                    "type": "IP_ADDRESS",
                    "value": val,
                    "start": match.start(),
                    "end": match.end(),
                    "source": "regex",
                })
        return results

    def detect_ssn(self, text: str) -> List[Dict[str, Any]]:
        results = []
        pattern = r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"
        for match in re.finditer(pattern, text):
            results.append({
                "type": "SSN",
                "value": match.group(0),
                "start": match.start(),
                "end": match.end(),
                "source": "regex",
            })
        return results

    def detect_credit_cards(self, text: str) -> List[Dict[str, Any]]:
        results = []
        pattern = r"\b(?:\d[ -]*?){13,19}\b"
        for match in re.finditer(pattern, text):
            candidate = match.group(0)
            clean_digits = re.sub(r"\D", "", candidate)
            if 13 <= len(clean_digits) <= 19 and is_luhn_valid(clean_digits):
                if len(set(clean_digits)) > 1:
                    results.append({
                        "type": "CREDIT_CARD",
                        "value": candidate,
                        "start": match.start(),
                        "end": match.end(),
                        "source": "regex",
                    })
        return results

    def detect_phones(self, text: str) -> List[Dict[str, Any]]:
        results = []
        for match in phonenumbers.PhoneNumberMatcher(text, "IN"):
            if phonenumbers.is_valid_number(match.number):
                matched_str = match.raw_string
                digits_only = re.sub(r"\D", "", matched_str)
                if len(digits_only) >= 7:
                    results.append({
                        "type": "PHONE",
                        "value": matched_str,
                        "start": match.start,
                        "end": match.end,
                        "source": "regex",
                    })

        custom_pattern = r"(?:\+91[\s\-]?)?(?:\(?0?\d{2,5}\)?[\s\-])?\d{3,4}[\s\-]?\d{3,4}\b"
        for match in re.finditer(custom_pattern, text):
            val = match.group(0)
            digits = re.sub(r"\D", "", val)
            if len(digits) >= 10:
                start, end = match.start(), match.end()
                if not any(
                    r["start"] <= start and r["end"] >= end for r in results
                ):
                    results.append({
                        "type": "PHONE",
                        "value": val,
                        "start": start,
                        "end": end,
                        "source": "regex",
                    })
        return results

    def detect_dob(self, text: str) -> List[Dict[str, Any]]:
        results = []
        date_pattern = r"\b(?:\d{1,2}[-/\.]\d{1,2}[-/\.]\d{2,4}|\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{2,4}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},\s+\d{2,4})\b"
        dob_keywords = re.compile(
            r"\b(?:date\s+of\s+birth|dob|birth\s+date|born)\b", re.IGNORECASE
        )

        for match in re.finditer(date_pattern, text, re.IGNORECASE):
            start, end = match.start(), match.end()
            context_start = max(0, start - 40)
            context_end = min(len(text), end + 40)
            context = text[context_start:context_end]

            if dob_keywords.search(context):
                results.append({
                    "type": "DOB",
                    "value": match.group(0),
                    "start": start,
                    "end": end,
                    "source": "rule",
                })
        return results

    def detect_company_rules(self, text: str) -> List[Dict[str, Any]]:
        results = []
        org_pattern = r"\b[A-Z0-9][A-Za-z0-9&\.\,\-\s]{1,50}?\b(?:Private\s+Limited|Pvt\.?\s*Ltd\.?|Limited|Ltd\.?|LLP|Corporation|Corp\.?|Industries|Securities|Technologies|Inc\.?|Motors|Bank|Financial\s+Services|Holdings|Trust|Partners|Associates)\b"
        for match in re.finditer(org_pattern, text):
            val = match.group(0).strip()
            val = re.sub(r"^[,\.\s]+", "", val)
            val_lower = val.lower()
            # Avoid matching standalone corporate suffixes like "Private Limited"
            # Ensure the base name (before the suffix) contains a meaningful
            # organization name (e.g., starts with a capitalized token)
            suffix_strip_re = re.compile(r"\b(?:private\s+limited|pvt\.?\s*ltd\.?|limited|ltd\.?|llp|corporation|corp\.?|inc\.?|trust|bank)\b$", re.IGNORECASE)
            base_name = suffix_strip_re.sub("", val).strip()

            # Quick filters preserved
            if (
                len(val) >= 4
                and val_lower not in GENERIC_ORG_DENYLIST
                and not any(val_lower.startswith(pfx) for pfx in ["our ", "the ", "this "])
                and "@" not in val
                and not any(
                    term in val_lower
                    for term in [
                        "capital expenditure",
                        "working capital",
                        "share capital",
                        "bank balances",
                        "key management",
                        "notional capital",
                        "ebi capital",
                        "wealth management",
                    ]
                )
            ):
                # Require that base_name contains at least one meaningful token
                # that looks like a proper name (Capitalized, length>=2)
                tokens = [t for t in re.split(r"\s+", base_name) if t]
                meaningful = False
                SUFFIX_WORDS = {
                    "private",
                    "pvt",
                    "pvt.",
                    "ltd",
                    "ltd.",
                    "limited",
                    "llp",
                    "inc",
                    "inc.",
                    "corporation",
                    "corp",
                    "corp.",
                    "trust",
                    "bank",
                    "financial",
                    "services",
                }
                for t in tokens:
                    tl = t.lower().strip(".\n\r, ")
                    if tl in SUFFIX_WORDS:
                        continue
                    if re.match(r"^[A-Z][a-zA-Z\.\&\-]{1,}$", t):
                        meaningful = True
                        break

                if meaningful:
                    results.append({
                        "type": "ORGANIZATION",
                        "value": val,
                        "start": match.start(),
                        "end": match.end(),
                        "source": "rule",
                    })
        return results

    def detect_address_rules(self, text: str) -> List[Dict[str, Any]]:
        results = []
        clean_text = text
        clean_text = re.sub(
            r"^.*?\b(?:incorporated\s+under\s+the\s+Companies\s+Act,?\s*\d{4},?\s*having\s+its\s+(?:registered|corporate)\s+office\s+at)\s*",
            "",
            clean_text,
            flags=re.IGNORECASE,
        )
        clean_text = re.sub(
            r"^(?:Registered\s+Office|Corporate\s+Office|Our\s+manufacturing\s+facility\s+located\s+at|The\s+registered\s+office\s+of\s+our\s+Company\s+located\s+at|The\s+corporate\s+office\s+of\s+our\s+company\s+located\s+at|having\s+its\s+registered\s+office\s+at)[\s:]*",
            "",
            clean_text,
            flags=re.IGNORECASE,
        )
        offset = len(text) - len(clean_text)

        pattern = r"\b(?:(?:Plot\s+No\.?|Survey\s+No\.?|Gat\s+No\.?|Flat\s+No\.?|House\s+No\.?|Building\s+No\.?|Tower\s+[A-Z0-9]+|Floor\s+\d+|Wing\s+[A-Z0-9]+|Flat\s+\d+|C-\d+|A-\d+|\d{1,4}(?:/\d{1,4})+|\d{3}\s*-\s*\d{3})\b[A-Za-z0-9\-/,\.\s–\(\)]{10,150}?\b[1-9][0-9]{2}\s?[0-9]{3}\b(?:[\s,]+(?:Maharashtra|Madhya Pradesh|Gujarat|Karnataka|Tamil Nadu|Delhi|India))*)"

        for match in re.finditer(pattern, clean_text):
            val = match.group(0).strip()
            val = re.sub(r"^[,\.\s\–\-]+", "", val)
            val_lower = val.lower()

            if re.match(r"^(?:19|20)\d{2}\b", val):
                self.rejected_address_date_legal_count += 1
                continue

            if REJECT_ADDRESS_CONTEXT_RE.search(val):
                self.rejected_address_date_legal_count += 1
                continue

            start_idx = match.start() + offset
            preceding_context = text[max(0, start_idx - 60) : start_idx]
            if REJECT_ADDRESS_CONTEXT_RE.search(preceding_context):
                self.rejected_address_date_legal_count += 1
                continue

            if (
                any(kw in val_lower for kw in ADDRESS_STRUCTURAL_KEYWORDS)
                and re.search(r"\d", val)
                and re.search(r"\b[1-9][0-9]{2}\s?[0-9]{3}\b", val)
            ):
                results.append({
                    "type": "ADDRESS",
                    "value": val,
                    "start": start_idx,
                    "end": start_idx + len(val),
                    "source": "rule",
                })

        return results

    def detect_spacy_entities(self, text: str) -> List[Dict[str, Any]]:
        results = []
        doc = self.nlp(text)
        for ent in doc.ents:
            val = ent.text.strip()
            val_lower = val.lower()

            if ent.label_ == "PERSON":
                words = val.split()
                if (
                    len(words) >= 2
                    and len(val) >= 4
                    and val_lower not in GENERIC_PERSON_DENYLIST
                    and not re.search(r"[\d/@:]", val)
                    and not any(
                        kw in val_lower for kw in ADDRESS_STRUCTURAL_KEYWORDS
                    )
                    and not any(
                        des in val_lower
                        for des in [
                            "limited",
                            "ltd",
                            "inc",
                            "corp",
                            "bank",
                            "fund",
                            "offer",
                            "bhavan",
                            "hospital",
                            "website",
                            "amount",
                            "price",
                            "rate",
                            "code",
                        ]
                    )
                    and all(re.match(r"^[A-Z][a-zA-Z\.]*$", w) for w in words)
                ):
                    # Reject legal/tax phrase false positives like "Tax Deducted"
                    if val_lower.startswith("tax deducted"):
                        continue
                    results.append({
                        "type": "PERSON",
                        "value": val,
                        "start": ent.start_char,
                        "end": ent.end_char,
                        "source": "spacy",
                    })
            elif ent.label_ == "ORG":
                if (
                    len(val) >= 4
                    and val_lower not in GENERIC_ORG_DENYLIST
                    and not any(val_lower.startswith(pfx) for pfx in ["our ", "the ", "this "])
                    and "@" not in val
                    and any(des in val_lower for des in CORPORATE_DESIGNATORS)
                    and not any(
                        term in val_lower
                        for term in [
                            "capital expenditure",
                            "working capital",
                            "share capital",
                            "bank balances",
                            "key management",
                            "notional capital",
                            "ebi capital",
                            "wealth management",
                        ]
                    )
                ):
                    # Ensure base name before corporate suffix is meaningful
                    suffix_strip_re = re.compile(r"\b(?:private\s+limited|pvt\.?\s*ltd\.?|limited|ltd\.?|llp|corporation|corp\.?|inc\.?|trust|bank)\b$", re.IGNORECASE)
                    base_name = suffix_strip_re.sub("", val).strip()
                    tokens = [t for t in re.split(r"\s+", base_name) if t]
                    SUFFIX_WORDS = {
                        "private",
                        "pvt",
                        "pvt.",
                        "ltd",
                        "ltd.",
                        "limited",
                        "llp",
                        "inc",
                        "inc.",
                        "corporation",
                        "corp",
                        "corp.",
                        "trust",
                        "bank",
                        "financial",
                        "services",
                    }
                    meaningful = False
                    for t in tokens:
                        tl = t.lower().strip(".\n\r, ")
                        if tl in SUFFIX_WORDS:
                            continue
                        if re.match(r"^[A-Z][a-zA-Z\.\&\-]{1,}$", t):
                            meaningful = True
                            break

                    if meaningful:
                        results.append({
                            "type": "ORGANIZATION",
                            "value": val,
                            "start": ent.start_char,
                            "end": ent.end_char,
                            "source": "spacy",
                        })
        return results

    def analyze(self, text: str) -> List[Dict[str, Any]]:
        all_detections = []

        all_detections.extend(self.detect_emails(text))
        all_detections.extend(self.detect_phones(text))
        all_detections.extend(self.detect_ips(text))
        all_detections.extend(self.detect_ssn(text))
        all_detections.extend(self.detect_credit_cards(text))

        all_detections.extend(self.detect_dob(text))
        all_detections.extend(self.detect_company_rules(text))
        all_detections.extend(self.detect_address_rules(text))

        all_detections.extend(self.detect_spacy_entities(text))

        return self._resolve_overlaps(all_detections)

    def _resolve_overlaps(
        self, detections: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        if not detections:
            return []

        priority_map = {
            "EMAIL": 10,
            "CREDIT_CARD": 10,
            "SSN": 10,
            "IP_ADDRESS": 10,
            "PHONE": 9,
            "DOB": 9,
            "ADDRESS": 8,
            "ORGANIZATION": 5,
            "PERSON": 4,
        }

        source_priority = {
            "regex": 3,
            "rule": 2,
            "spacy": 1,
        }

        detections.sort(key=lambda d: (d["start"], -(d["end"] - d["start"])))

        filtered: List[Dict[str, Any]] = []
        for det in detections:
            overlap = False
            for i, existing in enumerate(filtered):
                if max(det["start"], existing["start"]) < min(
                    det["end"], existing["end"]
                ):
                    overlap = True
                    p_det = (
                        priority_map.get(det["type"], 0),
                        source_priority.get(det["source"], 0),
                    )
                    p_ext = (
                        priority_map.get(existing["type"], 0),
                        source_priority.get(existing["source"], 0),
                    )

                    if p_det > p_ext:
                        filtered[i] = det
                    break
            if not overlap:
                filtered.append(det)

        return sorted(filtered, key=lambda d: d["start"])
