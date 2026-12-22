"""Shared logic for persisting a risk assessment and firing its side
effects (alerting, audit logging), plus case-status changes.

Used by both POST /risk/assessments (the client already computed the
assessment) and POST /report/email (the server computes it from raw
email text). Both inputs are duck-typed against
undercover.alerting.AssessmentLike, so this module needs to know
nothing about where the assessment came from.
"""

from __future__ import annotations

import logging

from fastapi import Request
from sqlalchemy.orm import Session

from undercover.alerting import AlertManager, AssessmentLike, build_alert
from undercover.api import models
from undercover.api.audit import safe_record_audit_event

logger = logging.getLogger(__name__)


def persist_risk_assessment(
    db: Session,
    request: Request,
    assessment_data: AssessmentLike,
    source: str,
    sender_email: str | None,
    audit_action: str = "risk_assessment.created",
) -> models.RiskAssessment:
    assessment = models.RiskAssessment(
        source=source,
        sender_email=sender_email,
        risk_score=assessment_data.risk_score,
        risk_level=assessment_data.risk_level,
    )
    assessment.factors = [
        models.RiskFactor(name=f.name, weight=f.weight, value=f.value, detail=f.detail)
        for f in assessment_data.factors
    ]
    db.add(assessment)
    db.commit()
    db.refresh(assessment)

    # A broken alert channel or a broken audit write must never take down
    # the submission itself -- the assessment is already committed by
    # this point. See docs/alerting.md and docs/audit-logging.md.
    try:
        alert = build_alert(assessment_data, source=source, sender_email=sender_email)
        AlertManager().maybe_alert(alert)
    except Exception:
        logger.exception("Alerting failed for risk assessment id=%s", assessment.id)

    safe_record_audit_event(
        db,
        request,
        action=audit_action,
        resource_type="risk_assessment",
        resource_id=assessment.id,
        detail=f"source={source!r}, risk_level={assessment.risk_level!r}",
    )

    return assessment


def change_case_status(
    db: Session,
    request: Request,
    assessment: models.RiskAssessment,
    new_status: str,
    via: str = "api",
) -> models.RiskAssessment:
    previous_status = assessment.status
    assessment.status = new_status
    db.commit()
    db.refresh(assessment)

    safe_record_audit_event(
        db,
        request,
        action="risk_assessment.status_changed",
        resource_type="risk_assessment",
        resource_id=assessment.id,
        detail=f"status: {previous_status!r} -> {new_status!r} (via {via})",
    )
    return assessment
