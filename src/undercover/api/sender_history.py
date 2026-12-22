"""Per-sender history queries shared by the anomaly, report, and dashboard
routes: load every stored phishing analysis that has a sender and run
Phase 4's anomaly detection over it."""

from __future__ import annotations

from sqlalchemy.orm import Session

from undercover.anomaly.detector import DEFAULT_CONTAMINATION, AnomalyDetector, AnomalyReport
from undercover.anomaly.features import AnalysisRecord, extract_sender_features
from undercover.api import models


def load_sender_records(db: Session) -> list[AnalysisRecord]:
    rows = (
        db.query(
            models.PhishingAnalysis.sender_email,
            models.PhishingAnalysis.verdict,
            models.PhishingAnalysis.combined_score,
            models.PhishingAnalysis.created_at,
        )
        .filter(models.PhishingAnalysis.sender_email.isnot(None))
        .all()
    )
    return [
        {
            "sender_email": row.sender_email,
            "verdict": row.verdict,
            "combined_score": row.combined_score,
            "created_at": row.created_at,
        }
        for row in rows
    ]


def sender_anomaly_report(
    db: Session, contamination: float = DEFAULT_CONTAMINATION
) -> AnomalyReport:
    features = extract_sender_features(load_sender_records(db))
    return AnomalyDetector(contamination=contamination).detect(features)


def sender_is_anomalous(db: Session, sender_email: str | None) -> bool | None:
    """True/False if the sender is in the anomaly report, None if it can't
    say (no sender, too little history, or scikit-learn missing)."""
    if not sender_email:
        return None
    report = sender_anomaly_report(db)
    row = next((r for r in report.results if r.sender_email == sender_email), None)
    return row.is_anomaly if row else None
