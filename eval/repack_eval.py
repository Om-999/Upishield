"""Reproduce APK tampering and repackaging evaluation against UPIShield."""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import os
from pathlib import Path
import sys
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.apk_analyzer import analyze_apk, load_apk_brands_config


def _collect_source_apks() -> list[Path]:
    sources: list[Path] = []
    brand_dir = PROJECT_ROOT / "samples" / "androzoo" / "brand"
    phone_dir = PROJECT_ROOT / "samples" / "phone"
    if brand_dir.is_dir():
        sources.extend(sorted(brand_dir.glob("in.org.npci.upiapp__*.apk")))
    phone_bhim = phone_dir / "in.org.npci.upiapp.apk"
    if phone_bhim.is_file():
        sources.append(phone_bhim)
    return sources


def make_tampered_apk(src: Path, dst: Path) -> None:
    """Copy ZIP entries (preserving old META-INF sigs) and inject an unsigned file."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w") as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.writestr("assets/tamper_payload.txt", b"tampered-by-upishield-eval\n")


def _generate_throwaway_signer() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "UPIShield Repack Eval"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "UPIShield Test"),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return key, cert


def make_repackaged_apk(src: Path, dst: Path) -> None:
    """Re-sign a copy of src with a fresh v1 JAR signature using a throwaway key."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    key, cert = _generate_throwaway_signer()

    manifest_lines = ["Manifest-Version: 1.0", "Created-By: UPIShield-Eval", ""]
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w") as zout:
        for item in zin.infolist():
            upper = item.filename.upper()
            if upper.startswith("META-INF/") and (
                upper == "META-INF/MANIFEST.MF"
                or upper.endswith((".SF", ".RSA", ".DSA", ".EC"))
            ):
                continue
            data = zin.read(item.filename)
            zout.writestr(item, data)
            if not item.is_dir() and not upper.startswith("META-INF/"):
                digest_b64 = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
                manifest_lines.append(f"Name: {item.filename}")
                manifest_lines.append(f"SHA-256-Digest: {digest_b64}")
                manifest_lines.append("")

        manifest_bytes = "\r\n".join(manifest_lines).encode("utf-8")
        manifest_digest = base64.b64encode(hashlib.sha256(manifest_bytes).digest()).decode(
            "ascii"
        )
        sf_bytes = (
            "Signature-Version: 1.0\r\n"
            "Created-By: UPIShield-Eval\r\n"
            f"SHA-256-Digest-Manifest: {manifest_digest}\r\n\r\n"
        ).encode("utf-8")
        sig_bytes = (
            pkcs7.PKCS7SignatureBuilder()
            .set_data(sf_bytes)
            .add_signer(cert, key, hashes.SHA256())
            .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
        )
        zout.writestr("META-INF/MANIFEST.MF", manifest_bytes)
        zout.writestr("META-INF/REPACK.SF", sf_bytes)
        zout.writestr("META-INF/REPACK.RSA", sig_bytes)


def _has_v1_signature(apk_path: Path) -> bool:
    with zipfile.ZipFile(apk_path, "r") as zf:
        return any(
            n.upper().startswith("META-INF/")
            and n.upper().endswith((".RSA", ".DSA", ".EC"))
            for n in zf.namelist()
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate tampered/repackaged APKs and evaluate UPIShield."
    )
    parser.add_argument(
        "--no-regenerate",
        action="store_true",
        help="Evaluate existing samples without regenerating them.",
    )
    args = parser.parse_args(argv)

    os.environ.pop("VT_API_KEY", None)
    load_apk_brands_config.cache_clear()

    sources = _collect_source_apks()
    tampered_dir = PROJECT_ROOT / "samples" / "tampered"
    repackaged_dir = PROJECT_ROOT / "samples" / "repackaged"

    if not args.no_regenerate:
        for src in sources:
            if _has_v1_signature(src):
                make_tampered_apk(src, tampered_dir / f"tamper__{src.name}")
            make_repackaged_apk(src, repackaged_dir / f"repack__{src.name}")

    targets: list[tuple[str, Path]] = []
    for src in sources:
        targets.append(("pristine", src))
    if tampered_dir.is_dir():
        for p in sorted(tampered_dir.glob("*.apk")):
            targets.append(("tampered", p))
    if repackaged_dir.is_dir():
        for p in sorted(repackaged_dir.glob("*.apk")):
            targets.append(("repackaged", p))

    print("category   | file | package | scheme | cert_verification | score | level")
    print("-----------+------+---------+--------+-------------------+-------+------")
    for category, path in targets:
        res = analyze_apk(path)
        print(
            f"{category:10s} | {path.name} | {res.details.get('package_name', '')} | "
            f"{res.details.get('signature_scheme') or '-':6s} | "
            f"{res.details.get('cert_verification', ''):17s} | "
            f"{res.score:5d} | {res.level}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
