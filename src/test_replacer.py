from replacer import PIIReplacer, is_luhn_valid


def test_replacer():
    replacer = PIIReplacer(seed=42)

    print("=" * 60)
    print("PII REPLACER UNIT TESTS")
    print("=" * 60)

    # 1. Test supported PII types generation
    print("\n--- 1. Testing Generation across all 9 PII types ---")
    sample_originals = {
        "PERSON": "Sarthak Malvadkar",
        "EMAIL": "cs.connect@kshinternational.com",
        "PHONE": "+91 20 4505 0000",
        "ORGANIZATION": "KSH International Limited",
        "ADDRESS": "11/3, Village Birdewadi, Chakan, Pune 410501",
        "SSN": "123-45-6789",
        "CREDIT_CARD": "4111-2222-3333-4444",
        "DOB": "15/08/1990",
        "IP_ADDRESS": "192.168.1.1",
    }

    generated_replacements = {}
    for t, orig in sample_originals.items():
        rep = replacer.get_or_create_replacement(t, orig)
        generated_replacements[t] = rep
        assert rep is not None and len(rep) > 0, f"Failed generation for {t}"
        assert (
            rep.lower() != orig.lower()
        ), f"Original returned as replacement for {t}"
        print(f"[{t:<12}] Original: {orig[:30]:<30} -> Replacement: {rep}")

    # 2. Test Consistency: Same original value returns exact same replacement
    print("\n--- 2. Testing Consistency (Same Input -> Same Output) ---")
    for t, orig in sample_originals.items():
        rep1 = replacer.get_or_create_replacement(t, orig)
        rep2 = replacer.get_or_create_replacement(t, orig)
        assert (
            rep1 == rep2
        ), f"Consistency failure for {t}: {rep1} != {rep2}"
    print(
        "[SUCCESS] All 9 PII types produced 100% consistent mappings for identical inputs."
    )

    # 3. Test Differentiation: Different inputs produce different outputs
    print(
        "\n--- 3. Testing Differentiation (Different Inputs -> Different Outputs) ---"
    )
    p1 = replacer.get_or_create_replacement("PERSON", "Sarthak Malvadkar")
    p2 = replacer.get_or_create_replacement("PERSON", "Rohit Kushal Hegde")
    assert (
        p1 != p2
    ), f"Different inputs received same replacement: {p1} == {p2}"
    print(f"PERSON 1: {p1}")
    print(f"PERSON 2: {p2}")
    print(
        "[SUCCESS] Different inputs correctly received distinct fake replacements."
    )

    # 4. Test Format Validity
    print("\n--- 4. Testing Format Rules ---")
    email_rep = replacer.get_or_create_replacement("EMAIL", "test@example.com")
    assert "@" in email_rep and "." in email_rep, "EMAIL format invalid"
    print(f"EMAIL Format Check      : {email_rep} [PASS]")

    cc_rep = replacer.get_or_create_replacement(
        "CREDIT_CARD", "4532-1111-2222-3333"
    )
    assert is_luhn_valid(cc_rep), "Credit Card failed Luhn validation"
    print(f"CREDIT_CARD Luhn Check  : {cc_rep} [PASS]")

    phone_rep = replacer.get_or_create_replacement("PHONE", "+91 20 4505 0000")
    assert phone_rep.startswith("+91"), "PHONE country code missing"
    print(f"PHONE Format Check      : {phone_rep} [PASS]")

    ip_rep = replacer.get_or_create_replacement("IP_ADDRESS", "10.0.0.1")
    assert ip_rep.startswith("10."), "IP_ADDRESS format invalid"
    print(f"IP_ADDRESS Format Check : {ip_rep} [PASS]")

    print("\n" + "=" * 60)
    print("ALL 5 REPLACER UNIT TEST SUITES PASSED SUCCESSFULLY!")
    print("=" * 60)


if __name__ == "__main__":
    test_replacer()
