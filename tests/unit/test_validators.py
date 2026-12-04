"""Checksum validator tests. All identifiers are SYNTHETIC.

Valid examples are generated with the check-digit functions from fixed synthetic
bodies. Algorithm correctness is pinned by published, non-personal test vectors
(Verhoeff "236" -> 3, standard Luhn test card numbers) and by error-detection
properties, so the generator is not just checking itself.
"""

import itertools

import pytest

from agent.classifier.categories import PIICategory
from agent.classifier.detectors import AADHAAR_DETECTOR, CARD_NUMBER_DETECTOR, GSTIN_DETECTOR
from agent.classifier.validators import (
    GSTIN_LEGACY_STATE_CODES,
    GSTIN_STATE_CODES,
    VALIDATION_METHODS,
    GstinValidationResult,
    ValidationStatus,
    classify_gstin,
    gstin_check_character,
    is_valid_aadhaar,
    is_valid_card_number,
    is_valid_gstin,
    luhn_check_digit,
    luhn_is_valid,
    normalize_aadhaar,
    normalize_card_number,
    validate,
    verhoeff_check_digit,
    verhoeff_is_valid,
)
from agent.classifier.validators import verhoeff as verhoeff_mod


def with_verhoeff(body: str) -> str:
    return body + verhoeff_check_digit(body)


def with_luhn(body: str) -> str:
    return body + luhn_check_digit(body)


def with_gstin_check(body14: str) -> str:
    return body14 + gstin_check_character(body14)


def other_digit(d: str) -> str:
    return str((int(d) + 1) % 10)


MALFORMED: list[object] = [None, "", " ", 123456789012, 12.5, b"234567890123", ["2"], "\n"]


# --------------------------------------------------------------------------- Verhoeff


def test_verhoeff_published_vectors() -> None:
    assert verhoeff_check_digit("236") == "3"
    assert verhoeff_is_valid("2363")
    assert not verhoeff_is_valid("2364")
    assert verhoeff_check_digit("12345") == "1"
    assert verhoeff_check_digit("142857") == "0"


def test_verhoeff_tables_are_consistent() -> None:
    d, p, inv = verhoeff_mod._D, verhoeff_mod._P, verhoeff_mod._INV
    digits = set(range(10))
    assert all(set(row) == digits for row in d)  # Latin square
    assert all(set(row) == digits for row in p)  # permutations
    assert all(d[j][inv[j]] == 0 for j in range(10))
    for i in range(1, 8):  # p[i] is p[1] applied i times
        assert p[i] == tuple(p[1][p[i - 1][k]] for k in range(10))


def test_verhoeff_detects_every_single_digit_error() -> None:
    number = with_verhoeff("73918264051")
    for pos, ch in enumerate(number):
        for repl in "0123456789":
            if repl != ch:
                assert not verhoeff_is_valid(number[:pos] + repl + number[pos + 1 :])


def test_verhoeff_detects_every_adjacent_transposition() -> None:
    number = with_verhoeff("73918264051")
    for pos in range(len(number) - 1):
        a, b = number[pos], number[pos + 1]
        if a != b:
            assert not verhoeff_is_valid(number[:pos] + b + a + number[pos + 2 :])


@pytest.mark.parametrize("bad", ["", "12a4", "١٢٣", "12 34", "-123"])
def test_verhoeff_rejects_non_digits(bad: str) -> None:
    assert not verhoeff_is_valid(bad)
    with pytest.raises(ValueError, match="ASCII digits"):
        verhoeff_check_digit(bad)


# --------------------------------------------------------------------------- Aadhaar

AADHAAR_BODIES = ["73918264051", "29384756102", "50000000001", "99999999999"]


@pytest.mark.parametrize("body", AADHAAR_BODIES)
def test_aadhaar_valid(body: str) -> None:
    number = with_verhoeff(body)
    assert is_valid_aadhaar(number)
    assert validate(PIICategory.AADHAAR, number) is ValidationStatus.VALID


@pytest.mark.parametrize("body", AADHAAR_BODIES)
def test_aadhaar_invalid_checksum(body: str) -> None:
    number = with_verhoeff(body)
    bad = number[:-1] + other_digit(number[-1])
    assert not is_valid_aadhaar(bad)
    assert validate(PIICategory.AADHAAR, bad) is ValidationStatus.INVALID


def test_aadhaar_with_spaces() -> None:
    n = with_verhoeff("73918264051")
    for form in (f"{n[:4]} {n[4:8]} {n[8:]}", f"{n[:4]}{n[4:8]} {n[8:]}", f"{n[:4]}\t{n[4:]}"):
        assert is_valid_aadhaar(form)
        assert normalize_aadhaar(form) == n


@pytest.mark.parametrize(
    "transform",
    [
        lambda n: f"{n[:4]}  {n[4:8]} {n[8:]}",  # double space
        lambda n: f"{n[:4]}-{n[4:8]}-{n[8:]}",  # hyphens not permitted
        lambda n: f" {n}",  # surrounding whitespace
        lambda n: f"{n} ",
        lambda n: f"{n[:2]} {n[2:]}",  # wrong grouping
    ],
)
def test_aadhaar_bad_separators(transform: object) -> None:
    n = with_verhoeff("73918264051")
    assert not is_valid_aadhaar(transform(n))  # type: ignore[operator]


@pytest.mark.parametrize("length", [0, 1, 11, 13, 16])
def test_aadhaar_wrong_length(length: int) -> None:
    assert not is_valid_aadhaar(("7391826405173918")[:length])


def test_aadhaar_leading_zero_or_one_rejected() -> None:
    for first in "01":
        body = first + "3918264051"
        assert not is_valid_aadhaar(with_verhoeff(body))


@pytest.mark.parametrize("bad", [*MALFORMED, "73918264051X", "ABCDEFGHIJKL", "७३९१८२६४०५१२"])
def test_aadhaar_non_numeric_and_malformed(bad: object) -> None:
    assert not is_valid_aadhaar(bad)
    assert normalize_aadhaar(bad) is None


# --------------------------------------------------------------------------- Luhn


@pytest.mark.parametrize(
    "number",
    [
        "4111111111111111",
        "5555555555554444",
        "378282246310005",
        "6011111111111117",
        "4222222222222",
    ],
)
def test_luhn_published_test_card_numbers(number: str) -> None:
    assert luhn_is_valid(number)
    assert is_valid_card_number(number)


def test_luhn_detects_every_single_digit_error() -> None:
    number = with_luhn("527391846205173")
    for pos, ch in enumerate(number):
        for repl in "0123456789":
            if repl != ch:
                assert not luhn_is_valid(number[:pos] + repl + number[pos + 1 :])


@pytest.mark.parametrize("length", [13, 14, 15, 16, 17, 18, 19])
def test_card_supported_lengths(length: int) -> None:
    number = with_luhn(("5273918462051739184")[: length - 1])
    assert len(number) == length
    assert is_valid_card_number(number)


@pytest.mark.parametrize("length", [11, 12, 20, 21])
def test_card_out_of_range_lengths(length: int) -> None:
    number = with_luhn(("527391846205173918462")[: length - 1])
    assert luhn_is_valid(number)  # checksum fine, length is not
    assert not is_valid_card_number(number)


def test_card_invalid_checksum() -> None:
    number = with_luhn("527391846205173")
    assert not is_valid_card_number(number[:-1] + other_digit(number[-1]))
    assert validate(PIICategory.CARD_NUMBER, "4111111111111112") is ValidationStatus.INVALID


def test_card_spaces_and_hyphens() -> None:
    n = with_luhn("527391846205173")
    groups = [n[i : i + 4] for i in range(0, 16, 4)]
    for form in (" ".join(groups), "-".join(groups), f"{groups[0]} {groups[1]}-{n[8:]}"):
        assert normalize_card_number(form) == n
        assert is_valid_card_number(form)


@pytest.mark.parametrize(
    "bad",
    [
        *MALFORMED,
        "4111 1111 1111 111a",
        "4111.1111.1111.1111",
        "4111  1111 1111 1111",  # double separator
        "4111--1111-1111-1111",
        "-4111111111111111",
        "4111111111111111-",
        " 4111111111111111",
        "४१११११११११११११११",  # non-ASCII digits
    ],
)
def test_card_letters_and_malformed(bad: object) -> None:
    assert not is_valid_card_number(bad)
    assert normalize_card_number(bad) is None


def test_luhn_check_digit_rejects_bad_input() -> None:
    with pytest.raises(ValueError, match="ASCII digits"):
        luhn_check_digit("12a")


# --------------------------------------------------------------------------- GSTIN

GSTIN_BODIES = ["29ZQXPS7391K1Z", "07QZWCB4826J2Z", "38ABCFE0001H9Z", "97AAAPA1111AAZ"]


@pytest.mark.parametrize("body", GSTIN_BODIES)
def test_gstin_valid(body: str) -> None:
    gstin = with_gstin_check(body)
    assert is_valid_gstin(gstin)
    assert classify_gstin(gstin) is GstinValidationResult.VALID_CURRENT
    assert validate(PIICategory.GSTIN, gstin) is ValidationStatus.VALID
    assert GSTIN_DETECTOR.find_all(gstin)[0].value == gstin


@pytest.mark.parametrize("body", GSTIN_BODIES)
def test_gstin_every_wrong_check_character_rejected(body: str) -> None:
    good = with_gstin_check(body)
    for ch in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        if ch != good[-1]:
            assert not is_valid_gstin(body + ch)


def test_gstin_checksum_detects_single_character_changes() -> None:
    good = with_gstin_check("29ZQXPS7391K1Z")
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    for pos in range(14):
        for ch in alphabet:
            if ch != good[pos]:
                mutated = good[:pos] + ch + good[pos + 1 :]
                assert gstin_check_character(mutated[:14]) != good[-1]


CURRENT_STATE_CODES = [f"{n:02d}" for n in (*range(1, 25), 26, 27, *range(29, 39))] + ["97"]
LEGACY_STATE_CODES = ["25", "28"]
INVALID_STATE_CODES = ["00", "99", "39", "40", "50", "96", "98"]


def gstin_for_state(state: str) -> str:
    return with_gstin_check(state + "ZQXPS7391K1Z")


def test_gstin_state_code_sets_match_approved_rule() -> None:
    assert set(CURRENT_STATE_CODES) == GSTIN_STATE_CODES
    assert set(LEGACY_STATE_CODES) == GSTIN_LEGACY_STATE_CODES
    assert not GSTIN_STATE_CODES & GSTIN_LEGACY_STATE_CODES
    assert "99" not in GSTIN_STATE_CODES | GSTIN_LEGACY_STATE_CODES


@pytest.mark.parametrize("state", CURRENT_STATE_CODES)
def test_gstin_current_state_codes(state: str) -> None:
    gstin = gstin_for_state(state)
    assert classify_gstin(gstin) is GstinValidationResult.VALID_CURRENT
    assert is_valid_gstin(gstin)
    assert validate(PIICategory.GSTIN, gstin) is ValidationStatus.VALID


@pytest.mark.parametrize("state", LEGACY_STATE_CODES)
def test_gstin_legacy_state_codes(state: str) -> None:
    gstin = gstin_for_state(state)
    assert classify_gstin(gstin) is GstinValidationResult.LEGACY_CODE
    # Not silently accepted as current ...
    assert not is_valid_gstin(gstin)
    # ... and not discarded as ordinary invalid data.
    assert validate(PIICategory.GSTIN, gstin) is ValidationStatus.LEGACY


@pytest.mark.parametrize("state", LEGACY_STATE_CODES)
def test_gstin_legacy_code_still_requires_valid_pan_and_checksum(state: str) -> None:
    good = gstin_for_state(state)
    wrong_check = good[:14] + ("A" if good[14] != "A" else "B")
    assert classify_gstin(wrong_check) is GstinValidationResult.INVALID_CHECKSUM
    bad_pan = with_gstin_check(state + "ZQXDS7391K1Z")
    assert classify_gstin(bad_pan) is GstinValidationResult.INVALID_PAN
    for value in (wrong_check, bad_pan):
        assert validate(PIICategory.GSTIN, value) is ValidationStatus.INVALID


def test_gstin_code_99_is_invalid_state_code() -> None:
    gstin = gstin_for_state("99")
    assert GSTIN_DETECTOR.search(gstin)  # the regex alone still finds it
    assert classify_gstin(gstin) is GstinValidationResult.INVALID_STATE_CODE
    assert not is_valid_gstin(gstin)
    assert validate(PIICategory.GSTIN, gstin) is ValidationStatus.INVALID


@pytest.mark.parametrize("state", INVALID_STATE_CODES)
def test_gstin_unrecognised_state_codes(state: str) -> None:
    gstin = gstin_for_state(state)  # correct checksum, so only the state code is wrong
    assert classify_gstin(gstin) is GstinValidationResult.INVALID_STATE_CODE
    assert not is_valid_gstin(gstin)
    assert validate(PIICategory.GSTIN, gstin) is ValidationStatus.INVALID


@pytest.mark.parametrize("state", ["00", "99"])
def test_gstin_invalid_state_code_reported_before_checksum(state: str) -> None:
    wrong_check = gstin_for_state(state)[:14] + "0"
    assert classify_gstin(wrong_check) is GstinValidationResult.INVALID_STATE_CODE


def test_gstin_classify_reports_each_failure_kind() -> None:
    good = gstin_for_state("29")
    assert classify_gstin("27ABCPE1234F1Y5") is GstinValidationResult.INVALID_FORMAT
    assert classify_gstin(None) is GstinValidationResult.INVALID_FORMAT
    assert classify_gstin(with_gstin_check("29ZQXDS7391K1Z")) is GstinValidationResult.INVALID_PAN
    bad_check = good[:14] + ("A" if good[14] != "A" else "B")
    assert classify_gstin(bad_check) is GstinValidationResult.INVALID_CHECKSUM
    assert classify_gstin(good) is GstinValidationResult.VALID_CURRENT


@pytest.mark.parametrize(
    "pan",
    ["ZQXDS7391K", "ZQXZS7391K", "ZQXES7391K"],  # 4th char not a PAN holder-type code
)
def test_gstin_invalid_embedded_pan(pan: str) -> None:
    gstin = with_gstin_check("29" + pan + "1Z")
    assert GSTIN_DETECTOR.search(gstin)  # the Day 3 regex alone accepts it
    assert not is_valid_gstin(gstin)


@pytest.mark.parametrize(
    "bad",
    [
        *MALFORMED,
        "29ZQXPS7391K1Z",  # 14 chars
        "29ZQXPS7391K1Z55",  # 16 chars
        "29zqxps7391k1z5",  # lower case
        "29ZQXPS7391K0Z5",  # entity number 0
        "29ZQXPS7391K1Y5",  # 14th char not Z
        " 29ZQXPS7391K1Z5",
        "29ZQXPS7391K1Z-",
    ],
)
def test_gstin_malformed(bad: object) -> None:
    assert not is_valid_gstin(bad)
    assert classify_gstin(bad) is not GstinValidationResult.VALID_CURRENT


@pytest.mark.parametrize("bad", ["", "29ZQXPS7391K1", "29ZQXPS7391K1z", "29ZQXPS7391K1@"])
def test_gstin_check_character_rejects_bad_input(bad: str) -> None:
    with pytest.raises(ValueError, match="GSTIN checksum input") as exc_info:
        gstin_check_character(bad)
    assert "ZQXPS" not in str(exc_info.value)


# --------------------------------------------------------------------------- dispatcher


def test_validation_methods_cover_checksum_categories() -> None:
    assert dict(VALIDATION_METHODS) == {
        PIICategory.AADHAAR: "verhoeff",
        PIICategory.CARD_NUMBER: "luhn",
        PIICategory.GSTIN: "gstin-mod36",
    }


@pytest.mark.parametrize(
    "category",
    [PIICategory.PAN, PIICategory.EMAIL, PIICategory.IFSC, PIICategory.INDIAN_MOBILE],
)
def test_categories_without_checksum_are_not_applicable(category: PIICategory) -> None:
    assert validate(category, "anything") is ValidationStatus.NOT_APPLICABLE


@pytest.mark.parametrize("bad", MALFORMED)
def test_validate_never_raises(bad: object) -> None:
    for category in PIICategory:
        validate(category, bad)


def test_detection_and_validation_are_separate_stages() -> None:
    # The regex accepts the shape; only the validator rejects the checksum.
    good = with_verhoeff("73918264051")
    bad = good[:-1] + other_digit(good[-1])
    assert AADHAAR_DETECTOR.search(bad)
    assert not is_valid_aadhaar(bad)

    card_bad = "4111111111111112"
    assert CARD_NUMBER_DETECTOR.search(card_bad)
    assert not is_valid_card_number(card_bad)


def test_luhn_pass_rate_is_one_in_ten() -> None:
    # Documented limitation: Luhn accepts ~10% of random digit strings.
    bodies = ["".join(p) for p in itertools.islice(itertools.product("0123456789", repeat=4), 1000)]
    passing = sum(luhn_is_valid("411111111" + b) for b in bodies)
    assert passing == 100
