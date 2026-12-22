"""Aggregates per-sender features from stored phishing analyses.

Phase 4 needs something to detect anomalies *in* -- here, that's each
sender's history of submitted phishing analyses (Phase 2's output,
persisted by Phase 3): how many messages they've sent, how risky those
messages scored, and how regular their sending times are.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import TypedDict

# Circular stddev is unbounded as sends approach a uniform spread across the
# day; cap it at the linear stddev of a uniform 0-23 spread (~6.9h) so one
# perfectly-random sender can't dominate the feature's scale.
_MAX_HOUR_STDDEV = 6.92


def circular_hour_stddev(hours: list[int]) -> float:
    """Standard deviation of send hours on a 24h clock, in hours.

    A linear stddev treats 23:00 and 00:00 as 23 hours apart, so a sender
    who reliably mails around midnight would look maximally irregular.
    This uses the circular (angular) standard deviation instead.
    """
    if len(hours) < 2:
        return 0.0
    angles = [2 * math.pi * h / 24 for h in hours]
    mean_cos = sum(math.cos(a) for a in angles) / len(angles)
    mean_sin = sum(math.sin(a) for a in angles) / len(angles)
    resultant = math.hypot(mean_cos, mean_sin)
    if resultant >= 1.0:
        return 0.0
    if resultant <= 0.0:
        return _MAX_HOUR_STDDEV
    stddev = math.sqrt(-2 * math.log(resultant)) * 24 / (2 * math.pi)
    return min(stddev, _MAX_HOUR_STDDEV)


class AnalysisRecord(TypedDict):
    sender_email: str | None
    verdict: str
    combined_score: float
    created_at: datetime


@dataclass(frozen=True)
class SenderFeatures:
    """Aggregate statistics for one sender's submitted phishing analyses."""

    sender_email: str
    message_count: int
    avg_combined_score: float
    max_combined_score: float
    phishing_ratio: float
    suspicious_ratio: float
    send_hour_stddev: float

    def to_vector(self) -> list[float]:
        return [
            float(self.message_count),
            self.avg_combined_score,
            self.max_combined_score,
            self.phishing_ratio,
            self.suspicious_ratio,
            self.send_hour_stddev,
        ]


def extract_sender_features(records: Iterable[AnalysisRecord]) -> list[SenderFeatures]:
    """Group analysis records by sender_email and compute aggregate features.

    Records with no sender_email are dropped -- there's nothing to
    attribute them to. A malformed `From` header can leave Phase 2's
    EmailMessage.sender_email empty, and Phase 1 DLP scans don't carry
    a sender at all.
    """
    by_sender: dict[str, list[AnalysisRecord]] = {}
    for record in records:
        sender = record.get("sender_email")
        if not sender:
            continue
        by_sender.setdefault(sender, []).append(record)

    features: list[SenderFeatures] = []
    for sender, sender_records in by_sender.items():
        scores = [r["combined_score"] for r in sender_records]
        verdicts = [r["verdict"] for r in sender_records]
        hours = [r["created_at"].hour for r in sender_records]
        count = len(sender_records)
        features.append(
            SenderFeatures(
                sender_email=sender,
                message_count=count,
                avg_combined_score=sum(scores) / count,
                max_combined_score=max(scores),
                phishing_ratio=verdicts.count("phishing") / count,
                suspicious_ratio=verdicts.count("suspicious") / count,
                send_hour_stddev=circular_hour_stddev(hours),
            )
        )
    return features
