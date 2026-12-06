"""Клієнт NVD CVE API 2.0: заголовки та один GET-запит.

Модуль лише отримує відповідь сервісу. Семантичну перевірку даних
виконує :mod:`labs.lab04.analysis`.
"""

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT = (3.05, 10)
API_KEY_ENV = "NVD_API_KEY"


class UnexpectedStatusError(Exception):
    """Сервіс повернув статус, відмінний від 200, без HTTP-помилки (напр. 3xx)."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"Неочікуваний HTTP-статус: {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Повертає заголовки запиту до NVD.

    Завжди містить ``Accept: application/json``. Якщо змінна середовища
    ``NVD_API_KEY`` має непорожнє значення, додає заголовок ``apiKey``
    з очищеним від крайніх пробілів ключем. Змінна читається під час виклику.
    """
    headers = {"Accept": "application/json"}
    api_key = os.getenv(API_KEY_ENV)
    if api_key is not None and api_key.strip():
        headers["apiKey"] = api_key.strip()
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконує один GET-запит до NVD за ``cveId`` і повертає декодований JSON.

    Raises:
        requests.exceptions.ConnectionError: помилка з'єднання.
        requests.exceptions.Timeout: перевищено таймаут.
        requests.exceptions.HTTPError: HTTP-статус 4xx або 5xx.
        UnexpectedStatusError: інший статус, відмінний від 200.
        requests.exceptions.JSONDecodeError: тіло не є коректним JSON.
    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
