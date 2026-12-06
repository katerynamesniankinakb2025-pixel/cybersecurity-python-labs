# ЛР №4. Інтеграція з NVD CVE API 2.0 та автоматизоване тестування

Консольна утиліта шукає запис CVE у National Vulnerability Database (NVD),
перевіряє структуру відповіді, вибирає оцінку CVSS v3.1 і застосовує правило
варіанта. Результат — один JSON-об'єкт у `stdout`.

## Варіант

`shared/student.py` → `VARIANT_NUMBER = 1`.

Правило варіанта 1: `score >= 7.0` **і** `cvssData.attackVector == "NETWORK"`
у тій самій вибраній оцінці (перший елемент `type="Primary"`, інакше перший).

## Встановлення

З кореня репозиторію, Python 3.12+:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Запуск

Локальний режим (без мережі):

```powershell
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Мережевий режим (один ручний запит; ключ необов'язковий):

```powershell
python -m labs.lab04.main --cve CVE-2021-44228
```

Якщо змінна `NVD_API_KEY` непорожня, ключ передається в заголовку `apiKey`
(не в URL). Ключ не зберігайте у файлах проєкту.

Коди завершення: `0` — звіт сформовано (зокрема `not_found`, `insufficient_data`);
`1` — помилка отримання, читання чи перевірки даних; `2` — неправильні
аргументи або номер варіанта. Помилки виводяться у `stderr`.

## Формат звіту

| Ключ | Значення |
|---|---|
| `cve_id` | запитаний ідентифікатор |
| `variant` | номер варіанта |
| `description` | англійський опис або `null` |
| `vuln_status` | статус NVD або `null` |
| `cvss_version` | `"3.1"` або `null` |
| `score` | вибрана оцінка або `null` |
| `score_source` | джерело вибраної оцінки або `null` |
| `vector` | вектор вибраної оцінки або `null` |
| `rule` | `{"threshold", "field", "expected"}` |
| `observed` | значення `rule.field` у вибраній оцінці або `null` |
| `decision` | `not_found` / `rejected` / `insufficient_data` / `review` / `other` |

## Структура

- `api_client.py` — `build_headers()`, `fetch_response(cve_id)` (один GET,
  `timeout=(3.05, 10)`, `allow_redirects=False`).
- `analysis.py` — `extract_record(payload, cve_id)`, `build_report(record, cve_id, variant)`.
- `main.py` — `load_response(path)`, `main(argv=None)`.
- `data/nvd_sample.json` — синтетичний запис `CVE-2099-10001`.
- `tests/` — тести аналізу, клієнта й CLI; `conftest.py` блокує справжні запити Requests.

## Перевірка

```powershell
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```
