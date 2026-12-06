"""Перевірка відповіді NVD, вибір оцінки CVSS v3.1 і правило варіанта.

Функції модуля працюють лише з переданими аргументами: не читають файлів,
змінних середовища чи часу, не виконують HTTP-запитів, нічого не друкують
і не змінюють отриманий ``payload``. Порушення контракту — ``ValueError``.
"""

import math
from typing import Any

# variant -> (поріг T, поле cvssData, очікуване значення)
VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}


class InvalidNvdDataError(ValueError):
    """Відповідь NVD або аргументи аналізу порушують контракт роботи."""


REPORT_KEYS = (
    "cve_id",
    "variant",
    "description",
    "vuln_status",
    "cvss_version",
    "score",
    "score_source",
    "vector",
    "rule",
    "observed",
    "decision",
)


def _optional_str(container: dict[str, Any], key: str, where: str) -> str | None:
    """Повертає None для відсутнього поля, інакше вимагає непорожній рядок."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise InvalidNvdDataError(f"{where}.{key} має бути непорожнім рядком")
    return value


def _select_description(cve: dict[str, Any]) -> str | None:
    """Перевіряє ``descriptions`` і повертає перший непорожній опис англійською."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise InvalidNvdDataError("cve.descriptions має бути списком")
    selected: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise InvalidNvdDataError("елементи cve.descriptions мають бути об'єктами")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise InvalidNvdDataError("descriptions[].lang і value мають бути рядками")
        if selected is None and lang == "en" and value.strip():
            selected = value
    return selected


def _validate_score(value: Any) -> float | int:
    """Перевіряє baseScore: скінченне число 0–10, не bool."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidNvdDataError("cvssData.baseScore має бути числом")
    if not math.isfinite(value) or not 0 <= value <= 10:
        raise InvalidNvdDataError(
            "cvssData.baseScore має бути скінченним числом від 0 до 10"
        )
    return value


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Повертає вибрану оцінку cvssMetricV31 або None, якщо оцінки немає.

    Пріоритет має перший елемент із ``type == "Primary"``, інакше — перший.
    """
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise InvalidNvdDataError("cve.metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    entries = metrics["cvssMetricV31"]
    if not isinstance(entries, list):
        raise InvalidNvdDataError("metrics.cvssMetricV31 має бути списком")
    if not entries:
        return None
    if not all(isinstance(entry, dict) for entry in entries):
        raise InvalidNvdDataError("елементи cvssMetricV31 мають бути об'єктами")
    for entry in entries:
        if entry.get("type") == "Primary":
            return entry
    return entries[0]


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    None означає, що ``vulnerabilities`` порожній (запис не знайдено).

    Формат внутрішнього запису (новий словник, без посилань на ``payload``):
        ``cve_id`` (str) — ідентифікатор із відповіді;
        ``vuln_status`` (str | None) — статус NVD;
        ``description`` (str | None) — перший непорожній опис ``en``;
        ``score`` (int | float | None) — baseScore вибраної оцінки v3.1;
        ``cvss_version``, ``score_source``, ``vector`` (str | None) —
        ``cvssData.version``, ``source`` і ``cvssData.vectorString``
        вибраної оцінки;
        ``cvss_data`` (dict | None) — копія ``cvssData`` вибраної оцінки
        для перевірки поля варіанта в :func:`build_report`.

    Для статусу ``Rejected`` або відсутнього статусу оцінки не аналізуються,
    і всі поля оцінки дорівнюють None.

    Raises:
        ValueError: відповідь порушує контракт (структура, типи, значення).
    """
    if not isinstance(payload, dict):
        raise InvalidNvdDataError("відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise InvalidNvdDataError("vulnerabilities має бути списком")
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise InvalidNvdDataError(
            "vulnerabilities має містити не більше одного елемента"
        )
    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise InvalidNvdDataError("елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise InvalidNvdDataError("cve.id не збігається із запитаним ідентифікатором")

    record: dict[str, Any] = {
        "cve_id": cve_id,
        "vuln_status": _optional_str(cve, "vulnStatus", "cve"),
        "description": _select_description(cve),
        "score": None,
        "cvss_version": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }
    if record["vuln_status"] in (None, "Rejected"):
        return record

    metric = _select_metric(cve)
    if metric is None:
        return record
    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise InvalidNvdDataError("cvssData має бути об'єктом")
    if "baseScore" not in cvss_data:
        raise InvalidNvdDataError("у вибраній оцінці немає cvssData.baseScore")
    version = _optional_str(cvss_data, "version", "cvssData")
    if version is not None and version != "3.1":
        raise InvalidNvdDataError('cvssData.version має дорівнювати "3.1"')
    record.update(
        score=_validate_score(cvss_data["baseScore"]),
        cvss_version=version,
        score_source=_optional_str(metric, "source", "cvssMetricV31[]"),
        vector=_optional_str(cvss_data, "vectorString", "cvssData"),
        cvss_data=dict(cvss_data),
    )
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта до запису й повертає словник звіту.

    Порядок станів: ``not_found`` → ``rejected`` → ``insufficient_data`` →
    ``review`` (score >= T і поле == expected у тій самій оцінці) → ``other``.

    Raises:
        ValueError: невідомий варіант або null/недопустиме значення поля
            варіанта у вибраній оцінці.
    """
    if (
        not isinstance(variant, int)
        or isinstance(variant, bool)
        or variant not in VARIANT_RULES
    ):
        raise InvalidNvdDataError(f"невідомий номер варіанта: {variant!r}")
    threshold, field, expected = VARIANT_RULES[variant]
    report: dict[str, Any] = dict.fromkeys(REPORT_KEYS)
    report.update(
        cve_id=cve_id,
        variant=variant,
        rule={"threshold": threshold, "field": field, "expected": expected},
    )
    if record is None:
        report["decision"] = "not_found"
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]
    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    if record["vuln_status"] is None or record["score"] is None:
        report["decision"] = "insufficient_data"
        return report

    report.update(
        cvss_version=record["cvss_version"],
        score=record["score"],
        score_source=record["score_source"],
        vector=record["vector"],
    )
    cvss_data = record["cvss_data"]
    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss_data[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise InvalidNvdDataError(f"cvssData.{field} має недопустиме значення")
    report["observed"] = observed
    matches = record["score"] >= threshold and observed == expected
    report["decision"] = "review" if matches else "other"
    return report
