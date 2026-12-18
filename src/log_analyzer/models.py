from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional


def _parse_datetime(value):
    if value is None or isinstance(value, datetime):
        return value

    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return value


@dataclass
class Event:
    """One parsed and normalized log event."""

    source_ip: str
    event_time: Optional[datetime]
    event_type: str
    http_method: Optional[str] = None
    resource: Optional[str] = None
    status_code: Optional[int] = None
    user_agent: Optional[str] = None
    severity: str = "low"
    user: Optional[str] = None

    @classmethod
    def from_dict(cls, data):
        return cls(
            source_ip=data.get("source_ip"),
            event_time=_parse_datetime(data.get("event_time")),
            event_type=data.get("event_type", ""),
            http_method=data.get("http_method"),
            resource=data.get("resource"),
            status_code=data.get("status_code"),
            user_agent=data.get("user_agent"),
            severity=data.get("severity", "low"),
            user=data.get("user")
        )

    def to_dict(self):
        return {
            "source_ip": self.source_ip,
            "event_time": self.event_time,
            "event_type": self.event_type,
            "http_method": self.http_method,
            "resource": self.resource,
            "status_code": self.status_code,
            "user_agent": self.user_agent,
            "user": self.user,
            "severity": self.severity
        }


ALERT_KNOWN_FIELDS = {
    "alert_type",
    "severity",
    "source_ip",
    "source_ips",
    "evidence",
    "first_seen",
    "last_seen"
}


@dataclass
class Alert:
    """One security alert from a detector.

    Detector specific fields are kept in `extra` and restored by `to_dict`.
    """

    alert_type: str
    severity: str = "low"
    source_ip: Optional[str] = None
    source_ips: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data):
        data = dict(data)

        alert_type = data.pop("alert_type")
        severity = data.pop("severity", "low")
        source_ip = data.pop("source_ip", None)
        source_ips = list(data.pop("source_ips", []) or [])
        evidence = list(data.pop("evidence", []) or [])
        first_seen = _parse_datetime(data.pop("first_seen", None))
        last_seen = _parse_datetime(data.pop("last_seen", None))

        return cls(
            alert_type=alert_type,
            severity=severity,
            source_ip=source_ip,
            source_ips=source_ips,
            evidence=evidence,
            first_seen=first_seen,
            last_seen=last_seen,
            extra=data
        )

    def to_dict(self):
        result = {}

        if self.source_ip is not None:
            result["source_ip"] = self.source_ip

        if self.source_ips:
            result["source_ips"] = list(self.source_ips)

        result["alert_type"] = self.alert_type

        if self.evidence:
            result["evidence"] = list(self.evidence)

        if self.first_seen is not None:
            result["first_seen"] = self.first_seen

        if self.last_seen is not None:
            result["last_seen"] = self.last_seen

        result["severity"] = self.severity
        result.update(self.extra)

        return result


REPORT_KNOWN_FIELDS = {
    "total_lines",
    "total_events",
    "malformed_lines",
    "malformed_percentage",
    "empty_file",
    "no_valid_events",
    "allowlisted_events",
    "total_alerts",
    "alerts",
    "risk_results",
    "threats"
}


@dataclass
class Report:
    """Complete analysis result."""

    total_lines: int = 0
    total_events: int = 0
    malformed_lines: int = 0
    malformed_percentage: float = 0.0
    empty_file: bool = False
    no_valid_events: bool = False
    allowlisted_events: int = 0
    total_alerts: int = 0
    alerts: List[Alert] = field(default_factory=list)
    risk_results: List[Dict[str, Any]] = field(default_factory=list)
    threats: List[Dict[str, Any]] = field(default_factory=list)
    extra: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data):
        data = dict(data)

        raw_alerts = data.pop("alerts", []) or []
        alerts = [
            alert if isinstance(alert, Alert) else Alert.from_dict(alert)
            for alert in raw_alerts
        ]

        report = cls(
            total_lines=data.pop("total_lines", 0),
            total_events=data.pop("total_events", 0),
            malformed_lines=data.pop("malformed_lines", 0),
            malformed_percentage=data.pop("malformed_percentage", 0.0),
            empty_file=data.pop("empty_file", False),
            no_valid_events=data.pop("no_valid_events", False),
            allowlisted_events=data.pop("allowlisted_events", 0),
            total_alerts=data.pop("total_alerts", 0),
            alerts=alerts,
            risk_results=list(data.pop("risk_results", []) or []),
            threats=list(data.pop("threats", []) or []),
            extra=data
        )

        return report

    def to_dict(self):
        result = {
            "total_lines": self.total_lines,
            "total_events": self.total_events,
            "malformed_lines": self.malformed_lines,
            "malformed_percentage": self.malformed_percentage,
            "empty_file": self.empty_file,
            "no_valid_events": self.no_valid_events,
            "allowlisted_events": self.allowlisted_events,
            "total_alerts": self.total_alerts,
            "alerts": [
                alert.to_dict() if isinstance(alert, Alert) else dict(alert)
                for alert in self.alerts
            ],
            "risk_results": [dict(item) for item in self.risk_results],
            "threats": [dict(item) for item in self.threats]
        }

        result.update(self.extra)

        return result
