"""QR code image decoder and payload router for UPIShield."""

from pathlib import Path
import re

import cv2
import numpy as np

from engine.models import AnalysisResult, Finding
from engine.scoring import score_findings
from engine.upi_analyzer import analyze_upi
from engine.url_analyzer import analyze_url


def decode_qr_bytes(image_bytes: bytes) -> str:
    """Decode a QR code from raw image bytes and return its string payload."""
    if not image_bytes:
        raise ValueError("Image data is empty.")

    buffer = np.frombuffer(image_bytes, dtype=np.uint8)
    image = cv2.imdecode(buffer, cv2.IMREAD_COLOR)
    if image is None:
        raise ValueError("Could not decode image file.")

    detector = cv2.QRCodeDetector()
    data, _, _ = detector.detectAndDecode(image)
    if data:
        return data.strip()

    # Optional fallback if pyzbar is available in the environment.
    try:
        from pyzbar.pyzbar import decode as pyzbar_decode  # type: ignore

        decoded = pyzbar_decode(image)
        if decoded:
            return decoded[0].data.decode("utf-8", errors="replace").strip()
    except ImportError:
        pass

    raise ValueError("No readable QR code found in the image.")


def decode_qr_file(image_path: str | Path) -> str:
    """Read an image file from disk and decode its QR code payload."""
    path = Path(image_path)
    return decode_qr_bytes(path.read_bytes())


_ACTION_QR_SCHEMES = ("sms:", "smsto:", "mms:", "mmsto:", "intent:")
_SCHEME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def analyze_qr_payload(payload: str) -> AnalysisResult:
    """Route a decoded QR string to the UPI analyzer, URL analyzer, or unknown."""
    cleaned = payload.strip()
    if not cleaned:
        raise ValueError("QR code payload is empty.")

    lowered = cleaned.lower()
    if lowered.startswith("upi://"):
        result = analyze_upi(cleaned)
        result.details["qr_payload"] = cleaned
        result.details["routed_to"] = "upi"
        return result

    if lowered.startswith("http://") or lowered.startswith("https://"):
        result = analyze_url(cleaned)
        result.details["qr_payload"] = cleaned
        result.details["routed_to"] = "url"
        return result

    if lowered.startswith(_ACTION_QR_SCHEMES):
        finding = Finding(
            rule_id="QR-01",
            title="Suspicious app-launch QR code",
            severity="high",
            points=35,
            explanation=(
                "This QR code does not make a payment. It tries to open your "
                "messaging app or another app on your phone. Do not scan QR "
                "codes like this from unknown sources."
            ),
        )
        return score_findings(
            target_type="qr",
            target=cleaned,
            findings=[finding],
            details={"qr_payload": cleaned, "routed_to": "unknown"},
        )

    findings: list[Finding] = []
    if _SCHEME_PATTERN.match(cleaned):
        findings.append(
            Finding(
                rule_id="QR-00",
                title="Unchecked QR code scheme",
                severity="low",
                points=0,
                explanation="This QR code contains content we cannot check.",
            )
        )

    return score_findings(
        target_type="qr",
        target=cleaned,
        findings=findings,
        details={"qr_payload": cleaned, "routed_to": "unknown"},
        summary="Unknown QR payload: not a UPI payment request or web link.",
    )


def analyze_qr_bytes(image_bytes: bytes) -> AnalysisResult:
    """Decode QR code bytes and analyze the extracted payload."""
    payload = decode_qr_bytes(image_bytes)
    return analyze_qr_payload(payload)


def analyze_qr_file(image_path: str | Path) -> AnalysisResult:
    """Decode a QR code image file and analyze the extracted payload."""
    payload = decode_qr_file(image_path)
    return analyze_qr_payload(payload)
