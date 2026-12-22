"""Request validation: out-of-range values are rejected with 422 instead of
being stored (and later miscounted) or crashing deeper in the stack."""

import pytest

pytest.importorskip("fastapi")


@pytest.mark.parametrize(
    "path",
    ["/dlp/scans", "/phishing/analyses", "/risk/assessments", "/audit/log"],
)
@pytest.mark.parametrize("params", [{"limit": 0}, {"limit": -1}, {"limit": 10_000}, {"offset": -1}])
def test_pagination_bounds(client, path, params):
    assert client.get(path, params=params).status_code == 422


@pytest.mark.parametrize("contamination", [0, -0.1, 0.51, 0.9])
def test_anomaly_contamination_bounds(client, contamination):
    resp = client.get("/anomaly/senders", params={"contamination": contamination})
    assert resp.status_code == 422


def test_unknown_risk_level_rejected(client):
    resp = client.post(
        "/risk/assessments",
        json={"source": "x.eml", "risk_score": 0.5, "risk_level": "banana", "factors": []},
    )
    assert resp.status_code == 422


def test_risk_score_out_of_range_rejected(client):
    resp = client.post(
        "/risk/assessments",
        json={"source": "x.eml", "risk_score": 1.5, "risk_level": "high", "factors": []},
    )
    assert resp.status_code == 422


def test_unknown_verdict_rejected(client):
    resp = client.post(
        "/phishing/analyses",
        json={"source": "x.eml", "verdict": "maybe", "combined_score": 0.1, "rule_score": 0.1},
    )
    assert resp.status_code == 422


def test_unknown_risk_level_filter_rejected(client):
    assert client.get("/risk/assessments", params={"risk_level": "banana"}).status_code == 422


def test_empty_raw_email_rejected(client):
    resp = client.post("/report/email", json={"source": "x.eml", "raw_email": ""})
    assert resp.status_code == 422


def test_api_tests_do_not_create_a_database_file(client, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    client.get("/health")
    assert list(tmp_path.iterdir()) == []
