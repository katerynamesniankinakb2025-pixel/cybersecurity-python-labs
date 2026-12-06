"""Тести CLI: локальний режим, мережевий режим із двійником, коди виходу."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

CVE_ID = "CVE-2099-10001"
SECRET = "fake-secret-key-xyz"

EXPECTED_REPORT = {
    "cve_id": CVE_ID,
    "variant": 1,
    "description": "Synthetic vulnerability for offline API testing.",
    "vuln_status": "Analyzed",
    "cvss_version": "3.1",
    "score": 9.8,
    "score_source": "nvd@nist.gov",
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "rule": {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    "observed": "NETWORK",
    "decision": "review",
}


@pytest.fixture
def forbid_fetch(monkeypatch):
    """Двійник fetch_response, виклик якого провалює тест."""
    fake = Mock(side_effect=AssertionError("мережевий запит у локальному режимі"))
    monkeypatch.setattr(api_client, "fetch_response", fake)
    return fake


def write_json(tmp_path, payload, name="response.json"):
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_local_mode_prints_report_without_network(
    tmp_path, capsys, sample_payload, forbid_fetch
):
    path = write_json(tmp_path, sample_payload)

    code = main.main(["--cve", CVE_ID, "--input", str(path)])

    out, err = capsys.readouterr()
    assert code == 0
    assert json.loads(out) == EXPECTED_REPORT
    assert err == ""
    forbid_fetch.assert_not_called()


def test_local_mode_with_repository_sample(capsys, forbid_fetch):
    code = main.main(["--cve", CVE_ID, "--input", "labs/lab04/data/nvd_sample.json"])
    assert code == 0
    assert json.loads(capsys.readouterr().out) == EXPECTED_REPORT


def test_local_not_found_exits_zero(tmp_path, capsys, sample_payload, forbid_fetch):
    sample_payload["vulnerabilities"] = []
    path = write_json(tmp_path, sample_payload)

    code = main.main(["--cve", CVE_ID, "--input", str(path)])

    assert code == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_local_insufficient_data_exits_zero(
    tmp_path, capsys, sample_payload, forbid_fetch
):
    del sample_payload["vulnerabilities"][0]["cve"]["metrics"]
    path = write_json(tmp_path, sample_payload)

    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "insufficient_data"


def test_missing_file_exits_one(tmp_path, capsys, forbid_fetch):
    code = main.main(["--cve", CVE_ID, "--input", str(tmp_path / "absent.json")])

    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "не вдалося прочитати файл" in err
    assert "Traceback" not in err


@pytest.mark.parametrize("content", ["{not json", "", '{"score": NaN}'])
def test_invalid_json_file_exits_one(tmp_path, capsys, forbid_fetch, content):
    path = tmp_path / "broken.json"
    path.write_text(content, encoding="utf-8")

    code = main.main(["--cve", CVE_ID, "--input", str(path)])

    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "не є коректним JSON" in err


def test_non_utf8_file_exits_one(tmp_path, capsys, forbid_fetch):
    path = tmp_path / "cp1251.json"
    path.write_bytes('{"опис": "текст"}'.encode("cp1251"))

    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    assert "UTF-8" in capsys.readouterr().err


def test_invalid_data_structure_exits_one(
    tmp_path, capsys, sample_payload, forbid_fetch
):
    sample_payload["vulnerabilities"][0]["cve"]["id"] = "CVE-2099-99999"
    path = write_json(tmp_path, sample_payload)

    code = main.main(["--cve", CVE_ID, "--input", str(path)])

    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "структурі" in err


def test_network_mode_uses_client(monkeypatch, capsys, sample_payload):
    fake_fetch = Mock(return_value=sample_payload)
    monkeypatch.setattr(api_client, "fetch_response", fake_fetch)

    code = main.main(["--cve", CVE_ID])

    assert code == 0
    fake_fetch.assert_called_once_with(CVE_ID)
    assert json.loads(capsys.readouterr().out) == EXPECTED_REPORT


def _http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError(f"{status} {SECRET}", response=response)


@pytest.mark.parametrize(
    "error, message",
    [
        (requests.exceptions.ConnectionError(SECRET), "з'єднатися"),
        (requests.exceptions.Timeout(SECRET), "час очікування"),
        (_http_error(404), "статус 404"),
        (_http_error(500), "статус 500"),
        (requests.exceptions.JSONDecodeError(SECRET, "{", 1), "не є коректним JSON"),
        (api_client.UnexpectedStatusError(302), "302"),
    ],
)
def test_network_errors_exit_one_without_leaks(monkeypatch, capsys, error, message):
    monkeypatch.setenv("NVD_API_KEY", SECRET)
    monkeypatch.setattr(api_client, "fetch_response", Mock(side_effect=error))

    code = main.main(["--cve", CVE_ID])

    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert message in err
    assert SECRET not in err
    assert "Traceback" not in err


def test_http_error_through_real_client(monkeypatch, capsys):
    response = Mock(spec=requests.Response)
    response.status_code = 404
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "404 Client Error", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    assert main.main(["--cve", CVE_ID]) == 1
    assert "статус 404" in capsys.readouterr().err


@pytest.mark.parametrize(
    "cve_id",
    [
        "cve-2021-44228",
        "CVE-21-44228",
        "CVE-2021-123",
        " CVE-2021-44228",
        "CVE-2021-44228 ",
        "CVE-2021-44228x",
        "CVE-２０２１-44228",
    ],
)
def test_invalid_cve_argument_exits_two(capsys, forbid_fetch, cve_id):
    with pytest.raises(SystemExit) as exc_info:
        main.main(["--cve", cve_id])
    assert exc_info.value.code == 2
    assert "--cve" in capsys.readouterr().err


def test_missing_cve_argument_exits_two(capsys, forbid_fetch):
    with pytest.raises(SystemExit) as exc_info:
        main.main(["--input", "labs/lab04/data/nvd_sample.json"])
    assert exc_info.value.code == 2


@pytest.mark.parametrize("bad_variant", [0, 16, -1, True, "1", 1.0, None])
def test_invalid_variant_exits_two(monkeypatch, capsys, forbid_fetch, bad_variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", bad_variant)

    code = main.main(["--cve", CVE_ID, "--input", "labs/lab04/data/nvd_sample.json"])

    out, err = capsys.readouterr()
    assert code == 2
    assert out == ""
    assert "VARIANT_NUMBER" in err
