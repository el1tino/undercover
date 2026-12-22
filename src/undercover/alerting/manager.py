"""AlertManager: decides whether a risk level crosses the alert
threshold and, if so, sends it through every configured channel."""

from __future__ import annotations

import os

from undercover.alerting.alert import Alert
from undercover.alerting.channels import AlertResult, SlackChannel, WebhookChannel

LEVEL_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
DEFAULT_THRESHOLD_ENV = "UNDERCOVER_ALERT_THRESHOLD"
DEFAULT_THRESHOLD = "high"


class AlertManager:
    def __init__(self, channels: list | None = None, threshold: str | None = None):
        self.channels = channels if channels is not None else [WebhookChannel(), SlackChannel()]
        configured = (threshold or os.environ.get(DEFAULT_THRESHOLD_ENV) or "").strip().lower()
        # An unrecognized value (a typo in the env var) falls back to the
        # default rather than silently disabling or over-triggering alerts.
        self.threshold = configured if configured in LEVEL_ORDER else DEFAULT_THRESHOLD

    def should_alert(self, risk_level: str) -> bool:
        return LEVEL_ORDER.get(risk_level, 0) >= LEVEL_ORDER[self.threshold]

    def maybe_alert(self, alert: Alert) -> list[AlertResult] | None:
        """Sends `alert` through every channel if its risk_level is at or
        above the threshold; returns None (no attempt made) otherwise."""
        if not self.should_alert(alert.risk_level):
            return None
        return [channel.send(alert) for channel in self.channels]
