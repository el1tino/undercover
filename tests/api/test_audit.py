import pytest

pytest.importorskip("fastapi")


class TestAuditLogging:
    def test_dlp_scan_creates_audit_entry(self, client):
        resp = client.post(
            "/dlp/scans",
            json={"source": "email.txt", "findings": [], "ner_ran": False},
        )
        scan_id = resp.json()["id"]

        log_resp = client.get("/audit/log")
        assert log_resp.status_code == 200
        entries = log_resp.json()
        assert len(entries) == 1
        assert entries[0]["action"] == "dlp_scan.created"
        assert entries[0]["resource_type"] == "dlp_scan"
        assert entries[0]["resource_id"] == scan_id
        assert entries[0]["source_ip"] is not None

    def test_phishing_analysis_creates_audit_entry(self, client):
        resp = client.post(
            "/phishing/analyses",
            json={
                "source": "phishing.eml",
                "verdict": "phishing",
                "combined_score": 0.9,
                "rule_score": 0.9,
                "rule_hits": [],
            },
        )
        analysis_id = resp.json()["id"]

        entries = client.get("/audit/log").json()
        assert len(entries) == 1
        assert entries[0]["action"] == "phishing_analysis.created"
        assert entries[0]["resource_id"] == analysis_id
        assert "phishing" in entries[0]["detail"]

    def test_risk_assessment_creates_audit_entry(self, client):
        resp = client.post(
            "/risk/assessments",
            json={
                "source": "phishing.eml",
                "risk_score": 0.9,
                "risk_level": "critical",
                "factors": [],
            },
        )
        assessment_id = resp.json()["id"]

        entries = client.get("/audit/log").json()
        assert len(entries) == 1
        assert entries[0]["action"] == "risk_assessment.created"
        assert entries[0]["resource_id"] == assessment_id

    def test_entries_ordered_newest_first(self, client):
        client.post(
            "/dlp/scans", json={"source": "a.txt", "findings": [], "ner_ran": False}
        )
        client.post(
            "/dlp/scans", json={"source": "b.txt", "findings": [], "ner_ran": False}
        )
        entries = client.get("/audit/log").json()
        assert len(entries) == 2
        assert entries[0]["detail"] == "source='b.txt', findings=0"
        assert entries[1]["detail"] == "source='a.txt', findings=0"

    def test_filter_by_resource_type(self, client):
        client.post(
            "/dlp/scans", json={"source": "a.txt", "findings": [], "ner_ran": False}
        )
        client.post(
            "/phishing/analyses",
            json={
                "source": "b.eml",
                "verdict": "clean",
                "combined_score": 0.0,
                "rule_score": 0.0,
                "rule_hits": [],
            },
        )
        entries = client.get(
            "/audit/log", params={"resource_type": "phishing_analysis"}
        ).json()
        assert len(entries) == 1
        assert entries[0]["resource_type"] == "phishing_analysis"

    def test_filter_by_action(self, client):
        client.post(
            "/dlp/scans", json={"source": "a.txt", "findings": [], "ner_ran": False}
        )
        entries = client.get(
            "/audit/log", params={"action": "risk_assessment.created"}
        ).json()
        assert entries == []

    def test_respects_limit(self, client):
        for i in range(3):
            client.post(
                "/dlp/scans",
                json={"source": f"file{i}.txt", "findings": [], "ner_ran": False},
            )
        entries = client.get("/audit/log", params={"limit": 2}).json()
        assert len(entries) == 2


@pytest.fixture()
def exploding_audit(monkeypatch):
    """Fail before the audit write touches the session."""

    def exploding_record_audit_event(*args, **kwargs):
        raise RuntimeError("simulated audit logging failure")

    monkeypatch.setattr("undercover.api.audit.record_audit_event", exploding_record_audit_event)


@pytest.fixture()
def audit_commit_fails(monkeypatch):
    """Fail *inside* the audit commit (NOT NULL violation on `action`), which
    leaves the session needing a rollback before the response can be built."""
    from undercover.api import audit

    real = audit.record_audit_event

    def failing_record_audit_event(db, **kwargs):
        return real(db, **{**kwargs, "action": None})

    monkeypatch.setattr(audit, "record_audit_event", failing_record_audit_event)


PHISHING_PAYLOAD = {
    "source": "phishing.eml",
    "verdict": "clean",
    "combined_score": 0.0,
    "rule_score": 0.0,
    "rule_hits": [{"name": "urgency_language", "description": "x", "weight": 0.15}],
}
RISK_PAYLOAD = {
    "source": "clean.eml",
    "risk_score": 0.1,
    "risk_level": "low",
    "factors": [{"name": "dlp", "weight": 0.2, "value": 0.1, "detail": "d"}],
}


@pytest.mark.parametrize("failure", ["exploding_audit", "audit_commit_fails"])
class TestAuditFailureIsolation:
    def test_dlp_submission_still_succeeds(self, client, failure, request):
        request.getfixturevalue(failure)
        resp = client.post(
            "/dlp/scans", json={"source": "email.txt", "findings": [], "ner_ran": False}
        )
        assert resp.status_code == 201
        assert resp.json()["source"] == "email.txt"

    def test_phishing_submission_still_succeeds(self, client, failure, request):
        request.getfixturevalue(failure)
        resp = client.post("/phishing/analyses", json=PHISHING_PAYLOAD)
        assert resp.status_code == 201
        assert resp.json()["rule_hits"][0]["name"] == "urgency_language"

    def test_risk_submission_still_succeeds(self, client, failure, request):
        request.getfixturevalue(failure)
        resp = client.post("/risk/assessments", json=RISK_PAYLOAD)
        assert resp.status_code == 201
        assert resp.json()["factors"][0]["name"] == "dlp"

    def test_status_change_still_succeeds(self, client, failure, request):
        assessment_id = client.post("/risk/assessments", json=RISK_PAYLOAD).json()["id"]
        request.getfixturevalue(failure)
        resp = client.patch(
            f"/risk/assessments/{assessment_id}/status", json={"status": "resolved"}
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "resolved"

    def test_failed_audit_writes_leave_no_partial_entries(self, client, failure, request):
        request.getfixturevalue(failure)
        client.post("/risk/assessments", json=RISK_PAYLOAD)
        assert client.get("/audit/log").json() == []
