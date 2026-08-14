import random
import re
from typing import Dict, Tuple
from faker import Faker


def is_luhn_valid(number_str: str) -> bool:
    digits = [int(d) for d in number_str if d.isdigit()]
    if not digits:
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


def generate_luhn_credit_card(rng: random.Random) -> str:
    # Generate 16-digit credit card number passing Luhn algorithm validation
    prefix = "4" + "".join([str(rng.randint(0, 9)) for _ in range(14)])
    digits = [int(d) for d in prefix]
    checksum = 0
    for idx, d in enumerate(digits[::-1]):
        if idx % 2 == 0:
            d_double = d * 2
            checksum += d_double - 9 if d_double > 9 else d_double
        else:
            checksum += d
    check_digit = (10 - (checksum % 10)) % 10
    card_num = prefix + str(check_digit)
    return f"{card_num[:4]}-{card_num[4:8]}-{card_num[8:12]}-{card_num[12:16]}"


class PIIReplacer:
    def __init__(self, seed: int = 42):
        self.seed = seed
        Faker.seed(seed)
        self.fake = Faker(["en_IN", "en_US"])
        self.rng = random.Random(seed)
        self.replacement_map: Dict[Tuple[str, str], str] = {}

    def generate_replacement(self, pii_type: str, original_value: str) -> str:
        orig = original_value.strip()

        if pii_type == "PERSON":
            fake_name = self.fake.name()
            while fake_name.lower() == orig.lower():
                fake_name = self.fake.name()
            return fake_name

        elif pii_type == "EMAIL":
            user_part = self.fake.user_name()
            domain = self.fake.domain_name()
            fake_email = f"{user_part}@{domain}"
            while fake_email.lower() == orig.lower():
                fake_email = f"{self.fake.user_name()}@{self.fake.domain_name()}"
            return fake_email

        elif pii_type == "PHONE":
            digits = "".join([str(self.rng.randint(0, 9)) for _ in range(10)])
            if orig.startswith("+91") or orig.startswith("+ 91"):
                return f"+91 {digits[:5]} {digits[5:]}"
            return f"+91 {digits[:5]} {digits[5:]}"

        elif pii_type == "ORGANIZATION":
            fake_company = self.fake.company()
            suffixes = [
                "Private Limited",
                "Pvt. Ltd.",
                "Pvt Ltd",
                "Limited",
                "Ltd",
                "LLP",
                "Corporation",
                "Inc",
                "Trust",
                "Bank",
            ]
            matched_suffix = None
            for s in suffixes:
                if re.search(
                    r"\b" + re.escape(s) + r"\b", orig, re.IGNORECASE
                ):
                    matched_suffix = s
                    break

            if matched_suffix:
                base_name = re.sub(
                    r"\b(Ltd|Limited|Inc|Corp|LLP|Pvt|Private|Trust|Bank)\b.*",
                    "",
                    fake_company,
                    flags=re.IGNORECASE,
                ).strip()
                if not base_name or len(base_name) < 2:
                    base_name = "Apex Horizon"
                return f"{base_name} {matched_suffix}"
            return fake_company

        elif pii_type == "ADDRESS":
            street_num = self.rng.randint(10, 999)
            building = self.rng.choice([
                "Tower 2",
                "Building 4",
                "Wing B",
                "Plot No. 42",
                "Flat 302",
            ])
            street = self.fake.street_name()
            city = self.fake.city()
            pin = self.rng.randint(100000, 999999)
            return f"{building}, {street_num} {street}, {city} - {pin}, Maharashtra, India"

        elif pii_type == "SSN":
            a = self.rng.randint(100, 899)
            b = self.rng.randint(10, 99)
            c = self.rng.randint(1000, 9999)
            return f"{a:03d}-{b:02d}-{c:04d}"

        elif pii_type == "CREDIT_CARD":
            return generate_luhn_credit_card(self.rng)

        elif pii_type == "DOB":
            fake_date = self.fake.date_of_birth(minimum_age=25, maximum_age=65)
            return fake_date.strftime("%d/%m/%Y")

        elif pii_type == "IP_ADDRESS":
            b = self.rng.randint(0, 255)
            c = self.rng.randint(0, 255)
            d = self.rng.randint(1, 254)
            return f"10.{b}.{c}.{d}"

        return f"[REDACTED_{pii_type}]"

    def get_or_create_replacement(
        self, pii_type: str, original_value: str
    ) -> str:
        key = (pii_type, original_value.strip())
        if key not in self.replacement_map:
            self.replacement_map[key] = self.generate_replacement(
                pii_type, original_value
            )
        return self.replacement_map[key]
