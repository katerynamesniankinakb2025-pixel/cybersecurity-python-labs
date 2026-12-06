"""CLI ЛР №4: запис NVD за ідентифікатором CVE і JSON-звіт за варіантом.

Запуск із кореня репозиторію::

    python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
    python -m labs.lab04.main --cve CVE-2021-44228

Коди завершення: 0 — звіт сформовано; 1 — помилка отримання, читання чи
перевірки даних; 2 — неправильні аргументи або номер варіанта.
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2


def _cve_id(value: str) -> str:
    """Тип аргументу argparse: повний збіг із ``CVE-[0-9]{4}-[0-9]{4,}``."""
    if CVE_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(
            "очікується ідентифікатор у форматі CVE-РРРР-NNNN (напр. CVE-2021-44228)"
        )
    return value


def _reject_constant(name: str) -> Any:
    """Забороняє нестандартні JSON-константи NaN та Infinity."""
    raise ValueError(f"недопустима JSON-константа {name}")


def load_response(path: Path) -> Any:
    """Читає локальну відповідь NVD із UTF-8 JSON-файла без мережевих запитів.

    Raises:
        OSError: файл неможливо прочитати.
        UnicodeDecodeError: файл не в кодуванні UTF-8.
        ValueError: вміст не є коректним JSON (зокрема json.JSONDecodeError).
    """
    text = Path(path).read_text(encoding="utf-8")
    return json.loads(text, parse_constant=_reject_constant)


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису NVD за CVE і перевірка правила варіанта.",
    )
    parser.add_argument(
        "--cve", required=True, type=_cve_id, help="ідентифікатор CVE-РРРР-NNNN"
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="шлях до локальної відповіді NVD (UTF-8 JSON); без мережевих запитів",
    )
    return parser


def _is_valid_variant(value: object) -> bool:
    """True, якщо номер варіанта — ціле число 1–15, не bool."""
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 15


def _error(message: str) -> None:
    """Друкує повідомлення про помилку у stderr."""
    print(f"Помилка: {message}", file=sys.stderr)


def _obtain_payload(cve_id: str, input_path: Path | None) -> Any:
    """Повертає відповідь NVD із файла (якщо задано) або з мережі."""
    if input_path is not None:
        return load_response(input_path)
    return api_client.fetch_response(cve_id)


def main(argv: list[str] | None = None) -> int:
    """Точка входу CLI. Повертає код завершення 0, 1 або 2."""
    variant = VARIANT_NUMBER
    if not _is_valid_variant(variant):
        _error("shared.student.VARIANT_NUMBER має бути цілим числом від 1 до 15")
        return EXIT_USAGE_ERROR

    args = build_parser().parse_args(argv)

    try:
        payload = _obtain_payload(args.cve, args.input)
    except requests.exceptions.Timeout:
        _error("перевищено час очікування відповіді NVD")
        return EXIT_DATA_ERROR
    except requests.exceptions.ConnectionError:
        _error("не вдалося з'єднатися з NVD")
        return EXIT_DATA_ERROR
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "невідомий"
        _error(f"NVD повернув HTTP-помилку, статус {status}")
        return EXIT_DATA_ERROR
    except api_client.UnexpectedStatusError as exc:
        _error(f"неочікуваний HTTP-статус відповіді NVD: {exc.status_code}")
        return EXIT_DATA_ERROR
    except requests.exceptions.JSONDecodeError:
        _error("відповідь NVD не є коректним JSON")
        return EXIT_DATA_ERROR
    except requests.exceptions.RequestException:
        _error("помилка HTTP-запиту до NVD")
        return EXIT_DATA_ERROR
    except OSError as exc:
        _error(f"не вдалося прочитати файл {args.input} ({type(exc).__name__})")
        return EXIT_DATA_ERROR
    except UnicodeDecodeError:
        _error(f"файл {args.input} не в кодуванні UTF-8")
        return EXIT_DATA_ERROR
    except ValueError as exc:
        _error(f"файл {args.input} не є коректним JSON: {exc}")
        return EXIT_DATA_ERROR

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as exc:
        _error(f"дані NVD не відповідають очікуваній структурі: {exc}")
        return EXIT_DATA_ERROR

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
