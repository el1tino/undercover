"""Append-only audit log of mutating API actions.

There's no authentication in this API (see
docs/phase3-api-and-database.md's Known Limitations), so this can't
record *who* did something in any meaningful identity sense -- only
*what* happened, *when*, and from *which* source IP. That's still
useful for after-the-fact investigation (a burst of submissions from
one IP, exactly when a given resource was created) even without a
login system, and it's the honest scope for what this API can audit
today.

Routes call safe_record_audit_event, never record_audit_event directly:
a failure here must never break the request that triggered it, the
same principle already applied to alerting.
"""

from __future__ import annotations

import logging

from fastapi import Request
from sqlalchemy.orm import Session

from undercover.api import models

logger = logging.getLogger(__name__)


def record_audit_event(
    db: Session,
    action: str,
    resource_type: str,
    resource_id: int | None = None,
    source_ip: str | None = None,
    detail: str | None = None,
) -> models.AuditLogEntry:
    entry = models.AuditLogEntry(
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        source_ip=source_ip,
        detail=detail,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def safe_record_audit_event(
    db: Session,
    request: Request,
    action: str,
    resource_type: str,
    resource_id: int | None = None,
    detail: str | None = None,
) -> None:
    """Record an audit entry, logging instead of raising on failure.

    The rollback matters: a failed commit leaves the session unusable, and
    the caller still has to serialize its response from that same session.
    """
    try:
        record_audit_event(
            db,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            source_ip=request.client.host if request.client else None,
            detail=detail,
        )
    except Exception:
        db.rollback()
        logger.exception("Audit logging failed for %s id=%s", resource_type, resource_id)
