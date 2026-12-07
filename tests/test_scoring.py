"""Unit tests for engine.models and engine.scoring."""

from engine.models import Finding
from engine.scoring import compute_score, get_risk_level, score_findings


def _make_finding(rule_id: str, points: int) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"Rule {rule_id}",
        severity="medium",
        points=points,
        explanation="Test explanation.",
    )


def test_compute_score_caps_at_100() -> None:
    findings = [_make_finding("URL-03", 30), _make_finding("URL-05", 25)] * 3
    assert compute_score(findings) == 100


def test_get_risk_level_thresholds() -> None:
    assert get_risk_level(0) == "Low risk"
    assert get_risk_level(29) == "Low risk"
    assert get_risk_level(30) == "Suspicious"
    assert get_risk_level(59) == "Suspicious"
    assert get_risk_level(60) == "High risk"
    assert get_risk_level(100) == "High risk"


def test_score_findings_empty_is_low_risk() -> None:
    result = score_findings(
        target_type="url",
        target="https://sbi.co.in",
        findings=[],
        details={"hostname": "sbi.co.in"},
    )
    assert result.score == 0
    assert result.level == "Low risk"
    assert result.findings == []
    assert "no obvious scam signs" in result.summary.lower()


def test_score_findings_builds_verdict() -> None:
    findings = [_make_finding("URL-03", 30), _make_finding("URL-05", 35)]
    result = score_findings(
        target_type="url",
        target="http://example.xyz",
        findings=findings,
    )
    assert result.score == 65
    assert result.level == "High risk"
    assert "2 warning signs" in result.summary
