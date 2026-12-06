"""Тести перевірки даних і правила варіанта 1 (score >= 7.0, attackVector == NETWORK)."""

import copy
import math

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE_ID = "CVE-2099-10001"
VARIANT = 1
RULE = {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"}
DESCRIPTION = "Synthetic vulnerability for offline API testing."
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def analyze(payload, variant=VARIANT):
    """Повний ланцюжок аналізу для запитаного CVE_ID."""
    return build_report(extract_record(payload, CVE_ID), CVE_ID, variant)


def test_sample_gives_review_for_variant_1(sample_payload):
    assert analyze(sample_payload) == {
        "cve_id": CVE_ID,
        "variant": 1,
        "description": DESCRIPTION,
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": VECTOR,
        "rule": RULE,
        "observed": "NETWORK",
        "decision": "review",
    }


def test_sample_gives_other_for_variant_8(sample_payload):
    assert analyze(sample_payload, variant=8)["decision"] == "other"


@pytest.mark.parametrize(
    "score, expected",
    [(6.9, "other"), (7.0, "review"), (7.1, "review")],
)
def test_threshold_boundary_with_network(sample_payload, cvss_data, score, expected):
    cvss_data["baseScore"] = score
    report = analyze(sample_payload)
    assert report["score"] == score
    assert report["decision"] == expected


@pytest.mark.parametrize("vector", ["ADJACENT_NETWORK", "LOCAL", "PHYSICAL"])
def test_non_network_vector_with_high_score_is_other(sample_payload, cvss_data, vector):
    cvss_data["attackVector"] = vector
    report = analyze(sample_payload)
    assert report["score"] == 9.8
    assert report["observed"] == vector
    assert report["decision"] == "other"


def test_not_found_has_only_identity_fields(sample_payload):
    sample_payload["vulnerabilities"] = []
    assert extract_record(sample_payload, CVE_ID) is None
    assert analyze(sample_payload) == {
        "cve_id": CVE_ID,
        "variant": 1,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": RULE,
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_score(sample_payload, cve):
    cve["vulnStatus"] = "Rejected"
    report = analyze(sample_payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == DESCRIPTION
    for key in ("cvss_version", "score", "score_source", "vector", "observed"):
        assert report[key] is None


def test_rejected_does_not_validate_scores(sample_payload, cve, cvss_data):
    cve["vulnStatus"] = "Rejected"
    cvss_data["baseScore"] = "broken"
    assert analyze(sample_payload)["decision"] == "rejected"


def test_missing_status_is_insufficient_data(sample_payload, cve):
    del cve["vulnStatus"]
    report = analyze(sample_payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == DESCRIPTION
    assert report["score"] is None
    assert report["observed"] is None


@pytest.mark.parametrize("variant_of_absence", ["metrics", "cvssMetricV31", "empty"])
def test_missing_score_is_insufficient_data(sample_payload, cve, variant_of_absence):
    if variant_of_absence == "metrics":
        del cve["metrics"]
    elif variant_of_absence == "cvssMetricV31":
        cve["metrics"] = {"cvssMetricV2": []}
    else:
        cve["metrics"]["cvssMetricV31"] = []
    report = analyze(sample_payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None


def test_missing_attack_vector_is_insufficient_data(sample_payload, cvss_data):
    del cvss_data["attackVector"]
    report = analyze(sample_payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize(
    "bad_score",
    [True, False, math.nan, math.inf, -math.inf, "9.8", None, -0.1, 10.1, [9.8]],
)
def test_invalid_base_score_raises(sample_payload, cvss_data, bad_score):
    cvss_data["baseScore"] = bad_score
    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE_ID)


def test_missing_base_score_in_present_metric_raises(sample_payload, cvss_data):
    del cvss_data["baseScore"]
    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE_ID)


@pytest.mark.parametrize("bad_vector", [None, "network", "NET", "", 1, True])
def test_invalid_attack_vector_raises(sample_payload, cvss_data, bad_vector):
    cvss_data["attackVector"] = bad_vector
    record = extract_record(sample_payload, CVE_ID)
    with pytest.raises(ValueError):
        build_report(record, CVE_ID, VARIANT)


def test_primary_has_priority_over_earlier_secondary(
    sample_payload, cve, metric_factory
):
    cve["metrics"]["cvssMetricV31"] = [
        metric_factory(9.8, "NETWORK", "secondary@example.invalid", "Secondary"),
        metric_factory(5.0, "NETWORK", "primary@example.invalid", "Primary"),
        metric_factory(9.0, "NETWORK", "second-primary@example.invalid", "Primary"),
    ]
    report = analyze(sample_payload)
    assert report["score"] == 5.0
    assert report["score_source"] == "primary@example.invalid"
    assert report["decision"] == "other"


def test_first_metric_selected_without_primary(sample_payload, cve, metric_factory):
    cve["metrics"]["cvssMetricV31"] = [
        metric_factory(8.1, "NETWORK", "first@example.invalid", "Secondary"),
        metric_factory(3.0, "LOCAL", "second@example.invalid", "Secondary"),
    ]
    report = analyze(sample_payload)
    assert report["score"] == 8.1
    assert report["score_source"] == "first@example.invalid"
    assert report["observed"] == "NETWORK"
    assert report["decision"] == "review"


def test_score_and_vector_come_from_same_metric(sample_payload, cve, metric_factory):
    cve["metrics"]["cvssMetricV31"] = [
        metric_factory(9.8, "LOCAL", "primary@example.invalid", "Primary"),
        metric_factory(9.8, "NETWORK", "secondary@example.invalid", "Secondary"),
    ]
    assert analyze(sample_payload)["decision"] == "other"


def test_optional_report_fields_absent_become_none(sample_payload, cve, cvss_data):
    del cvss_data["version"]
    del cvss_data["vectorString"]
    del cve["metrics"]["cvssMetricV31"][0]["source"]
    report = analyze(sample_payload)
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["score_source"] is None
    assert report["decision"] == "review"


def test_description_first_nonempty_english(sample_payload, cve):
    cve["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "First English."},
        {"lang": "en", "value": "Second English."},
    ]
    assert analyze(sample_payload)["description"] == "First English."


def test_description_none_without_english(sample_payload, cve):
    cve["descriptions"] = [{"lang": "es", "value": "Descripción"}]
    assert analyze(sample_payload)["description"] is None


def test_payload_is_not_modified(sample_payload):
    original = copy.deepcopy(sample_payload)
    analyze(sample_payload)
    assert sample_payload == original


def _set_path(payload, path, value):
    target = payload
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value


CVE_PATH = ("vulnerabilities", 0, "cve")
METRIC_PATH = (*CVE_PATH, "metrics", "cvssMetricV31", 0)


@pytest.mark.parametrize(
    "path, value",
    [
        (("vulnerabilities",), None),
        (("vulnerabilities",), {}),
        (CVE_PATH, None),
        ((*CVE_PATH, "id"), "CVE-2099-99999"),
        ((*CVE_PATH, "vulnStatus"), ""),
        ((*CVE_PATH, "vulnStatus"), None),
        ((*CVE_PATH, "descriptions"), "text"),
        ((*CVE_PATH, "descriptions"), [{"lang": "en"}]),
        ((*CVE_PATH, "metrics"), None),
        ((*CVE_PATH, "metrics"), []),
        ((*CVE_PATH, "metrics", "cvssMetricV31"), None),
        ((*CVE_PATH, "metrics", "cvssMetricV31"), {}),
        ((*CVE_PATH, "metrics", "cvssMetricV31"), ["not a dict"]),
        ((*METRIC_PATH, "cvssData"), None),
        ((*METRIC_PATH, "source"), ""),
        ((*METRIC_PATH, "cvssData", "version"), "3.0"),
        ((*METRIC_PATH, "cvssData", "version"), None),
        ((*METRIC_PATH, "cvssData", "vectorString"), 5),
    ],
)
def test_contract_violations_raise(sample_payload, path, value):
    _set_path(sample_payload, path, value)
    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE_ID)


@pytest.mark.parametrize("payload", [None, [], "text"])
def test_payload_must_be_object(payload):
    with pytest.raises(ValueError):
        extract_record(payload, CVE_ID)


def test_more_than_one_vulnerability_raises(sample_payload):
    item = sample_payload["vulnerabilities"][0]
    sample_payload["vulnerabilities"].append(copy.deepcopy(item))
    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE_ID)


@pytest.mark.parametrize("variant", [0, 16, True, "1", 1.0])
def test_build_report_rejects_unknown_variant(sample_payload, variant):
    record = extract_record(sample_payload, CVE_ID)
    with pytest.raises(ValueError):
        build_report(record, CVE_ID, variant)
