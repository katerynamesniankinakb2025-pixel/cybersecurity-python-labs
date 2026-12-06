"""Спільні фікстури тестів ЛР №4."""

import json
from pathlib import Path
from typing import Any

import pytest

SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_payload() -> dict[str, Any]:
    """Нова копія синтетичної відповіді NVD для кожного тесту."""
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def cve(sample_payload: dict[str, Any]) -> dict[str, Any]:
    """Об'єкт ``cve`` усередині ``sample_payload`` (для точкових змін)."""
    return sample_payload["vulnerabilities"][0]["cve"]


@pytest.fixture
def cvss_data(cve: dict[str, Any]) -> dict[str, Any]:
    """``cvssData`` єдиної оцінки v3.1 усередині ``sample_payload``."""
    return cve["metrics"]["cvssMetricV31"][0]["cvssData"]


def make_metric(
    score: float, attack_vector: str, source: str, metric_type: str
) -> dict[str, Any]:
    """Створює елемент cvssMetricV31 з мінімальним cvssData."""
    return {
        "source": source,
        "type": metric_type,
        "cvssData": {
            "version": "3.1",
            "vectorString": f"CVSS:3.1/AV:{attack_vector[0]}",
            "attackVector": attack_vector,
            "baseScore": score,
        },
    }


@pytest.fixture
def metric_factory():
    """Фабрика елементів cvssMetricV31 (кожен виклик — новий словник)."""
    return make_metric
