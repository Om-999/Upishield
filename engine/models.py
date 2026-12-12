"""Common data models for UPIShield analysis results."""

from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high"]
TargetType = Literal["url", "upi", "qr", "apk"]
RiskLevel = Literal["Low risk", "Unverified", "Suspicious", "High risk"]


class Finding(BaseModel):
    """Represents a single rule match or warning during analysis."""

    rule_id: str
    title: str
    severity: Severity
    points: int
    explanation: str


class AnalysisResult(BaseModel):
    """Aggregated static-analysis result for a URL, UPI link, QR code, or APK."""

    target_type: TargetType
    target: str
    score: int = Field(ge=0, le=100)
    level: RiskLevel
    findings: list[Finding] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
    summary: str
