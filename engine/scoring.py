"""Risk scoring and verdict generation for UPIShield."""

from typing import Any

from engine.models import AnalysisResult, Finding, RiskLevel, TargetType

MAX_SCORE = 100
LOW_RISK_MAX = 29
SUSPICIOUS_MAX = 59

_TARGET_NOUNS: dict[TargetType, str] = {
    "url": "link",
    "upi": "UPI payment request",
    "qr": "QR code",
    "apk": "Android app",
}


def compute_score(findings: list[Finding]) -> int:
    """Sum finding points and cap the total risk score at 100."""
    total = sum(max(0, finding.points) for finding in findings)
    return min(MAX_SCORE, total)


def get_risk_level(score: int) -> RiskLevel:
    """Map a numeric risk score (0-100) to a human-readable risk level."""
    if score <= LOW_RISK_MAX:
        return "Low risk"
    if score <= SUSPICIOUS_MAX:
        return "Suspicious"
    return "High risk"


def build_summary(
    target_type: TargetType,
    score: int,
    level: RiskLevel,
    findings: list[Finding],
) -> str:
    """Build a plain-language one-line verdict from the score and findings."""
    noun = _TARGET_NOUNS[target_type]
    flagged_count = sum(1 for finding in findings if finding.points > 0)

    if flagged_count == 0:
        return f"Low risk: no obvious scam signs were found in this {noun}."

    sign_word = "sign" if flagged_count == 1 else "signs"
    return (
        f"{level} (score {score}/100): "
        f"{flagged_count} warning {sign_word} found in this {noun}."
    )


def score_findings(
    target_type: TargetType,
    target: str,
    findings: list[Finding],
    details: dict[str, Any] | None = None,
    summary: str | None = None,
) -> AnalysisResult:
    """Compute the final score, risk level, and summary for a list of findings."""
    score = compute_score(findings)
    level = get_risk_level(score)
    verdict = summary or build_summary(target_type, score, level, findings)

    return AnalysisResult(
        target_type=target_type,
        target=target,
        score=score,
        level=level,
        findings=findings,
        details=details or {},
        summary=verdict,
    )
