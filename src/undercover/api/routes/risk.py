"""Endpoints for submitting, querying, and triaging unified risk assessments."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from undercover.api import models, schemas
from undercover.api.database import get_db
from undercover.api.risk_persistence import change_case_status, persist_risk_assessment
from undercover.api.schemas import MAX_PAGE_SIZE

router = APIRouter(prefix="/risk", tags=["risk"])


@router.post("/assessments", response_model=schemas.RiskAssessmentOut, status_code=201)
def create_assessment(
    payload: schemas.RiskAssessmentCreate, request: Request, db: Session = Depends(get_db)
) -> models.RiskAssessment:
    return persist_risk_assessment(
        db, request, payload, source=payload.source, sender_email=payload.sender_email
    )


@router.get("/assessments", response_model=list[schemas.RiskAssessmentSummary])
def list_assessments(
    limit: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(0, ge=0),
    status: schemas.CaseStatus | None = None,
    risk_level: schemas.RiskLevel | None = None,
    db: Session = Depends(get_db),
) -> list[models.RiskAssessment]:
    query = db.query(models.RiskAssessment)
    if status is not None:
        query = query.filter(models.RiskAssessment.status == status)
    if risk_level is not None:
        query = query.filter(models.RiskAssessment.risk_level == risk_level)
    return (
        query.order_by(models.RiskAssessment.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


@router.get("/assessments/{assessment_id}", response_model=schemas.RiskAssessmentOut)
def get_assessment(
    assessment_id: int, db: Session = Depends(get_db)
) -> models.RiskAssessment:
    assessment = db.get(models.RiskAssessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return assessment


@router.patch("/assessments/{assessment_id}/status", response_model=schemas.RiskAssessmentOut)
def update_assessment_status(
    assessment_id: int,
    payload: schemas.RiskAssessmentStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
) -> models.RiskAssessment:
    assessment = db.get(models.RiskAssessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    return change_case_status(db, request, assessment, payload.status, via="API")
