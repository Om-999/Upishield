"""FastAPI backend for UPIShield."""

from collections import defaultdict, deque
from io import BytesIO
import os
from pathlib import Path
import tempfile
import threading
import time

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from PIL import Image, UnidentifiedImageError
from pydantic import BaseModel, Field

from engine.apk_analyzer import analyze_apk
from engine.models import AnalysisResult
from engine.qr_decoder import analyze_qr_bytes
from engine.upi_analyzer import analyze_upi
from engine.url_analyzer import analyze_url

DEFAULT_MAX_APK_MB = 100
MAX_APK_MB = int(os.getenv("MAX_APK_MB", str(DEFAULT_MAX_APK_MB)))
MAX_APK_BYTES = MAX_APK_MB * 1024 * 1024  # 100 MB default
MAX_QR_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_QR_PIXELS = 25_000_000  # 25 MP cap against decompression bombs
_CHUNK_SIZE = 1024 * 1024  # 1 MB

RATE_LIMIT_MAX_REQUESTS = 30
RATE_LIMIT_WINDOW_SECONDS = 60.0
_rate_limit_lock = threading.Lock()
_rate_limit_buckets: dict[str, deque[float]] = defaultdict(deque)

_DEFAULT_ALLOWED_ORIGINS = "http://localhost:8501,http://127.0.0.1:8501"
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", _DEFAULT_ALLOWED_ORIGINS).split(",")
    if origin.strip()
]

app = FastAPI(
    title="UPIShield API",
    description="Static-analysis API for links, UPI URIs, QR codes, and APKs.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


def reset_rate_limiter() -> None:
    """Clear in-memory rate limit buckets (intended for tests)."""
    with _rate_limit_lock:
        _rate_limit_buckets.clear()


def enforce_rate_limit(request: Request) -> None:
    """Allow up to 30 requests per minute per client IP."""
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS

    with _rate_limit_lock:
        bucket = _rate_limit_buckets[client_ip]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Please try again in a minute.",
            )
        bucket.append(now)


@app.exception_handler(Exception)
async def _unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Ensure unexpected errors return a generic message without stack traces."""
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal server error occurred."},
    )


class UrlRequest(BaseModel):
    """Request body for URL analysis."""

    url: str = Field(..., min_length=1)


class UpiRequest(BaseModel):
    """Request body for UPI URI analysis."""

    upi_uri: str = Field(..., min_length=1)


@app.get("/health", dependencies=[Depends(enforce_rate_limit)])
def health_check() -> dict[str, str]:
    """Return service health status."""
    return {"status": "ok"}


@app.post(
    "/analyze/url",
    response_model=AnalysisResult,
    dependencies=[Depends(enforce_rate_limit)],
)
def analyze_url_endpoint(payload: UrlRequest) -> AnalysisResult:
    """Analyze a web URL for phishing and scam indicators."""
    try:
        return analyze_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail="Unable to analyze the provided URL."
        ) from exc


@app.post(
    "/analyze/upi",
    response_model=AnalysisResult,
    dependencies=[Depends(enforce_rate_limit)],
)
def analyze_upi_endpoint(payload: UpiRequest) -> AnalysisResult:
    """Analyze a upi://pay?... URI for payment scam indicators."""
    try:
        return analyze_upi(payload.upi_uri)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail="Unable to analyze the provided UPI URI."
        ) from exc


def _validate_qr_image_bytes(image_bytes: bytes) -> None:
    """Verify image integrity and enforce a pixel cap against decompression bombs."""
    previous_max_pixels = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_QR_PIXELS
    try:
        with Image.open(BytesIO(image_bytes)) as img:
            width, height = img.size
            if width <= 0 or height <= 0 or (width * height) > MAX_QR_PIXELS:
                raise HTTPException(
                    status_code=400,
                    detail="QR image dimensions exceed the allowed limit.",
                )
            img.verify()
    except HTTPException:
        raise
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError) as exc:
        raise HTTPException(
            status_code=400, detail="Invalid or unsupported image file."
        ) from exc
    finally:
        Image.MAX_IMAGE_PIXELS = previous_max_pixels


@app.post(
    "/analyze/qr",
    response_model=AnalysisResult,
    dependencies=[Depends(enforce_rate_limit)],
)
async def analyze_qr_endpoint(file: UploadFile = File(...)) -> AnalysisResult:
    """Decode an uploaded QR code image (max 5 MB) and analyze its payload."""
    chunks: list[bytes] = []
    total_bytes = 0

    while True:
        chunk = await file.read(_CHUNK_SIZE)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > MAX_QR_BYTES:
            raise HTTPException(
                status_code=413,
                detail="QR image exceeds the 5 MB limit.",
            )
        chunks.append(chunk)

    if total_bytes == 0:
        raise HTTPException(status_code=400, detail="Uploaded QR image is empty.")

    image_bytes = b"".join(chunks)
    _validate_qr_image_bytes(image_bytes)

    try:
        return analyze_qr_bytes(image_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail="Unable to analyze the uploaded QR image."
        ) from exc


@app.post(
    "/analyze/apk",
    response_model=AnalysisResult,
    dependencies=[Depends(enforce_rate_limit)],
)
async def analyze_apk_endpoint(file: UploadFile = File(...)) -> AnalysisResult:
    """Statically analyze an uploaded APK (default max 300 MB) and delete it afterward."""
    tmp_path: Path | None = None
    total_bytes = 0

    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".apk") as tmp_file:
            tmp_path = Path(tmp_file.name)
            while True:
                chunk = await file.read(_CHUNK_SIZE)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_APK_BYTES:
                    limit_mb = max(1, MAX_APK_BYTES // (1024 * 1024))
                    raise HTTPException(
                        status_code=413,
                        detail=f"APK file exceeds the {limit_mb} MB limit.",
                    )
                tmp_file.write(chunk)

        if total_bytes == 0:
            raise HTTPException(status_code=400, detail="Uploaded APK file is empty.")

        return analyze_apk(tmp_path)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=400, detail="Invalid or corrupted APK file."
        ) from exc
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
