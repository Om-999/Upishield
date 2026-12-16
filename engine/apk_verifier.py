"""Cryptographic APK signature verification for v1 (JAR), v2, and v3 schemes."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import struct
from typing import Literal
import zipfile

from asn1crypto import cms, x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding, rsa

VerificationStatus = Literal["verified", "invalid", "unverifiable", "unsigned"]

_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_APK_SIG_V2_BLOCK_ID = 0x7109871A
_APK_SIG_V3_BLOCK_ID = 0xF05368C0
_EOCD_MAGIC = b"PK\x05\x06"
_CHUNK_SIZE = 1024 * 1024  # 1 MB

# Content digest IDs used in APK Signature Scheme v2/v3
_CONTENT_DIGEST_CHUNKED_SHA256 = 1
_CONTENT_DIGEST_CHUNKED_SHA512 = 2

# Signature algorithm ID -> (key_family, hash_cls, content_digest_id)
_SIG_ALGO_INFO: dict[int, tuple[str, type[hashes.HashAlgorithm], int]] = {
    0x0101: ("rsa_pss", hashes.SHA256, _CONTENT_DIGEST_CHUNKED_SHA256),
    0x0102: ("rsa_pss", hashes.SHA512, _CONTENT_DIGEST_CHUNKED_SHA512),
    0x0103: ("rsa_pkcs1", hashes.SHA256, _CONTENT_DIGEST_CHUNKED_SHA256),
    0x0104: ("rsa_pkcs1", hashes.SHA512, _CONTENT_DIGEST_CHUNKED_SHA512),
    0x0201: ("ecdsa", hashes.SHA256, _CONTENT_DIGEST_CHUNKED_SHA256),
    0x0202: ("ecdsa", hashes.SHA512, _CONTENT_DIGEST_CHUNKED_SHA512),
    0x0301: ("dsa", hashes.SHA256, _CONTENT_DIGEST_CHUNKED_SHA256),
}

_HASH_BY_OID: dict[str, tuple[str, type[hashes.HashAlgorithm]]] = {
    "1.3.14.3.2.26": ("sha1", hashes.SHA1),
    "sha1": ("sha1", hashes.SHA1),
    "2.16.840.1.101.3.4.2.1": ("sha256", hashes.SHA256),
    "sha256": ("sha256", hashes.SHA256),
    "2.16.840.1.101.3.4.2.2": ("sha384", hashes.SHA384),
    "sha384": ("sha384", hashes.SHA384),
    "2.16.840.1.101.3.4.2.3": ("sha512", hashes.SHA512),
    "sha512": ("sha512", hashes.SHA512),
}


@dataclass(frozen=True)
class SignatureVerificationResult:
    """Outcome of cryptographic APK signature verification."""

    status: VerificationStatus
    scheme: str | None = None
    signer_cert_sha256_list: list[str] = field(default_factory=list)
    reason: str = ""


class _LengthPrefixedReader:
    """Cursor over little-endian uint32 length-prefixed Android sig-block buffers."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def read_u32(self) -> int:
        if self.pos + 4 > len(self.data):
            raise ValueError("Truncated uint32 in APK signing block.")
        val = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return val

    def read_bytes(self) -> bytes:
        length = self.read_u32()
        if self.pos + length > len(self.data):
            raise ValueError("Truncated length-prefixed bytes in APK signing block.")
        out = self.data[self.pos : self.pos + length]
        self.pos += length
        return out


def _find_eocd(file_bytes: memoryview) -> tuple[int, int, int]:
    """Locate ZIP End of Central Directory and return (eocd_offset, cd_offset, cd_size)."""
    total_len = len(file_bytes)
    search_start = max(0, total_len - 65557)
    tail = bytes(file_bytes[search_start:])
    idx = tail.rfind(_EOCD_MAGIC)
    while idx != -1:
        eocd_offset = search_start + idx
        if eocd_offset + 22 <= total_len:
            comment_len = struct.unpack_from("<H", file_bytes, eocd_offset + 20)[0]
            if eocd_offset + 22 + comment_len == total_len:
                cd_size = struct.unpack_from("<I", file_bytes, eocd_offset + 12)[0]
                cd_offset = struct.unpack_from("<I", file_bytes, eocd_offset + 16)[0]
                return eocd_offset, cd_offset, cd_size
        idx = tail.rfind(_EOCD_MAGIC, 0, idx)
    raise ValueError("Could not locate ZIP End of Central Directory.")


def _extract_signing_block_pairs(
    file_bytes: memoryview, cd_offset: int
) -> tuple[int, dict[int, bytes]] | None:
    """Extract (signing_block_start, {block_id: payload}) if an APK Signing Block exists."""
    if cd_offset < 32:
        return None
    magic_offset = cd_offset - 16
    if bytes(file_bytes[magic_offset:cd_offset]) != _APK_SIG_BLOCK_MAGIC:
        return None

    size_in_footer = struct.unpack_from("<Q", file_bytes, cd_offset - 24)[0]
    signing_block_start = cd_offset - size_in_footer - 8
    if signing_block_start < 0 or signing_block_start + 8 > cd_offset - 24:
        raise ValueError("Invalid APK Signing Block size.")

    size_in_header = struct.unpack_from("<Q", file_bytes, signing_block_start)[0]
    if size_in_header != size_in_footer:
        raise ValueError("APK Signing Block header/footer size mismatch.")

    pairs: dict[int, bytes] = {}
    pos = signing_block_start + 8
    end = cd_offset - 24
    while pos < end:
        if pos + 12 > end:
            raise ValueError("Truncated pair in APK Signing Block.")
        pair_len = struct.unpack_from("<Q", file_bytes, pos)[0]
        pos += 8
        if pair_len < 4 or pos + pair_len > end:
            raise ValueError("Invalid pair length in APK Signing Block.")
        pair_id = struct.unpack_from("<I", file_bytes, pos)[0]
        payload = bytes(file_bytes[pos + 4 : pos + pair_len])
        pairs[pair_id] = payload
        pos += pair_len

    return signing_block_start, pairs


def _compute_chunked_digests(
    file_bytes: memoryview,
    signing_block_start: int,
    cd_offset: int,
    eocd_offset: int,
    digest_ids: set[int],
) -> dict[int, bytes]:
    """Compute APK Signature Scheme v2/v3 chunked content digests."""
    eocd_copy = bytearray(file_bytes[eocd_offset:])
    struct.pack_into("<I", eocd_copy, 16, signing_block_start)

    sections = (
        file_bytes[:signing_block_start],
        file_bytes[cd_offset:eocd_offset],
        memoryview(eocd_copy),
    )

    algo_map: dict[int, tuple[str, list[bytes]]] = {}
    if _CONTENT_DIGEST_CHUNKED_SHA256 in digest_ids:
        algo_map[_CONTENT_DIGEST_CHUNKED_SHA256] = ("sha256", [])
    if _CONTENT_DIGEST_CHUNKED_SHA512 in digest_ids:
        algo_map[_CONTENT_DIGEST_CHUNKED_SHA512] = ("sha512", [])

    total_chunks = 0
    for section in sections:
        offset = 0
        sec_len = len(section)
        while offset < sec_len:
            chunk = section[offset : offset + _CHUNK_SIZE]
            prefix = b"\xa5" + struct.pack("<I", len(chunk))
            for algo_name, chunk_digests in algo_map.values():
                h = hashlib.new(algo_name)
                h.update(prefix)
                h.update(chunk)
                chunk_digests.append(h.digest())
            offset += len(chunk)
            total_chunks += 1

    results: dict[int, bytes] = {}
    top_prefix = b"\x5a" + struct.pack("<I", total_chunks)
    for digest_id, (algo_name, chunk_digests) in algo_map.items():
        h = hashlib.new(algo_name)
        h.update(top_prefix)
        for cd in chunk_digests:
            h.update(cd)
        results[digest_id] = h.digest()
    return results


def _verify_sig_bytes(
    public_key: object,
    key_family: str,
    hash_cls: type[hashes.HashAlgorithm],
    signature: bytes,
    data: bytes,
) -> bool:
    """Verify a signature with the given public key and algorithm."""
    try:
        if key_family == "rsa_pss" and isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hash_cls()),
                    salt_length=hash_cls().digest_size,
                ),
                hash_cls(),
            )
            return True
        if key_family == "rsa_pkcs1" and isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, data, padding.PKCS1v15(), hash_cls())
            return True
        if key_family == "ecdsa" and isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, data, ec.ECDSA(hash_cls()))
            return True
        if key_family == "dsa" and isinstance(public_key, dsa.DSAPublicKey):
            public_key.verify(signature, data, hash_cls())
            return True
    except InvalidSignature:
        return False
    return False


def _verify_v2_or_v3_block(
    file_bytes: memoryview,
    signing_block_start: int,
    cd_offset: int,
    eocd_offset: int,
    block_payload: bytes,
    scheme_name: str,
) -> SignatureVerificationResult:
    """Verify an APK Signature Scheme v2 or v3 signer block."""
    try:
        root = _LengthPrefixedReader(block_payload)
        signers_buf = _LengthPrefixedReader(root.read_bytes())
    except ValueError as exc:
        return SignatureVerificationResult(
            status="invalid", scheme=scheme_name, reason=str(exc)
        )

    parsed_signers: list[
        tuple[bytes, dict[int, bytes], list[bytes], list[tuple[int, bytes]], bytes]
    ] = []
    needed_digest_ids: set[int] = set()

    while signers_buf.remaining() > 0:
        try:
            signer = _LengthPrefixedReader(signers_buf.read_bytes())
            signed_data_bytes = signer.read_bytes()
            if scheme_name == "v3":
                _min_sdk = signer.read_u32()
                _max_sdk = signer.read_u32()
            signatures_buf = _LengthPrefixedReader(signer.read_bytes())
            public_key_bytes = signer.read_bytes()

            sd_reader = _LengthPrefixedReader(signed_data_bytes)
            digests_buf = _LengthPrefixedReader(sd_reader.read_bytes())
            certs_buf = _LengthPrefixedReader(sd_reader.read_bytes())

            digests: dict[int, bytes] = {}
            while digests_buf.remaining() > 0:
                d_entry = _LengthPrefixedReader(digests_buf.read_bytes())
                sig_algo_id = d_entry.read_u32()
                digest_val = d_entry.read_bytes()
                digests[sig_algo_id] = digest_val

            certs: list[bytes] = []
            while certs_buf.remaining() > 0:
                certs.append(certs_buf.read_bytes())

            signatures: list[tuple[int, bytes]] = []
            while signatures_buf.remaining() > 0:
                s_entry = _LengthPrefixedReader(signatures_buf.read_bytes())
                sig_algo_id = s_entry.read_u32()
                sig_val = s_entry.read_bytes()
                signatures.append((sig_algo_id, sig_val))
                if sig_algo_id in _SIG_ALGO_INFO:
                    needed_digest_ids.add(_SIG_ALGO_INFO[sig_algo_id][2])
        except ValueError as exc:
            return SignatureVerificationResult(
                status="invalid", scheme=scheme_name, reason=str(exc)
            )

        if not certs or not signatures:
            return SignatureVerificationResult(
                status="invalid",
                scheme=scheme_name,
                reason="Missing certificates or signatures in signer block.",
            )
        parsed_signers.append(
            (signed_data_bytes, digests, certs, signatures, public_key_bytes)
        )

    if not parsed_signers:
        return SignatureVerificationResult(
            status="invalid", scheme=scheme_name, reason="No signers in signing block."
        )
    if not needed_digest_ids:
        return SignatureVerificationResult(
            status="unverifiable",
            scheme=scheme_name,
            reason="No supported signature/digest algorithms in signing block.",
        )

    computed_digests = _compute_chunked_digests(
        file_bytes, signing_block_start, cd_offset, eocd_offset, needed_digest_ids
    )

    verified_certs: list[str] = []
    for signed_data_bytes, digests, certs, signatures, public_key_bytes in parsed_signers:
        try:
            public_key = serialization.load_der_public_key(public_key_bytes)
            leaf_cert = x509.load_der_x509_certificate(certs[0])
            leaf_pub_der = leaf_cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        except Exception as exc:
            return SignatureVerificationResult(
                status="invalid", scheme=scheme_name, reason=f"Invalid key/cert: {exc}"
            )

        if leaf_pub_der != public_key_bytes:
            return SignatureVerificationResult(
                status="invalid",
                scheme=scheme_name,
                reason="Signer public key does not match leaf certificate.",
            )

        signer_verified = False
        saw_supported_algo = False
        for sig_algo_id, sig_val in signatures:
            info = _SIG_ALGO_INFO.get(sig_algo_id)
            if info is None:
                continue
            saw_supported_algo = True
            key_family, hash_cls, content_digest_id = info
            if not _verify_sig_bytes(
                public_key, key_family, hash_cls, sig_val, signed_data_bytes
            ):
                return SignatureVerificationResult(
                    status="invalid",
                    scheme=scheme_name,
                    reason="Cryptographic signature verification failed.",
                )
            expected_digest = digests.get(sig_algo_id)
            actual_digest = computed_digests.get(content_digest_id)
            if expected_digest is None or actual_digest is None:
                return SignatureVerificationResult(
                    status="invalid",
                    scheme=scheme_name,
                    reason="Missing content digest for verified signature algorithm.",
                )
            if expected_digest != actual_digest:
                return SignatureVerificationResult(
                    status="invalid",
                    scheme=scheme_name,
                    reason="APK content digest mismatch.",
                )
            signer_verified = True

        if not saw_supported_algo:
            return SignatureVerificationResult(
                status="unverifiable",
                scheme=scheme_name,
                reason="Unsupported signature algorithm in signer block.",
            )
        if signer_verified:
            cert_sha = hashlib.sha256(certs[0]).hexdigest().lower()
            if cert_sha not in verified_certs:
                verified_certs.append(cert_sha)

    return SignatureVerificationResult(
        status="verified",
        scheme=scheme_name,
        signer_cert_sha256_list=verified_certs,
    )


def _parse_manifest_sections(manifest_bytes: bytes) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    """Parse MANIFEST.MF or .SF into (main_headers, {entry_name: headers})."""
    text = manifest_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n")
    unfolded_lines: list[str] = []
    for line in text.split("\n"):
        if line.startswith(" ") and unfolded_lines:
            unfolded_lines[-1] += line[1:]
        else:
            unfolded_lines.append(line)

    sections = "\n".join(unfolded_lines).split("\n\n")
    main_headers: dict[str, str] = {}
    entries: dict[str, dict[str, str]] = {}

    for idx, sec in enumerate(sections):
        if not sec.strip():
            continue
        headers: dict[str, str] = {}
        for line in sec.split("\n"):
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip()] = v.strip()
        if idx == 0:
            main_headers = headers
        elif "Name" in headers:
            entries[headers["Name"]] = headers

    return main_headers, entries


def _verify_cms_signature(sig_bytes: bytes, sf_bytes: bytes) -> str | None:
    """Verify a PKCS#7/CMS SignedData block over sf_bytes; return leaf cert SHA-256 or None."""
    try:
        content_info = cms.ContentInfo.load(sig_bytes)
        if content_info["content_type"].native != "signed_data":
            return None
        signed_data = content_info["content"]
        signer_infos = signed_data["signer_infos"]
        certs = signed_data["certificates"]
        if not signer_infos or not certs:
            return None
    except Exception:
        return None

    cert_map: dict[tuple[bytes, int], bytes] = {}
    all_cert_ders: list[bytes] = []
    for cert_choice in certs:
        if cert_choice.name != "certificate":
            continue
        cert_der = cert_choice.chosen.dump()
        all_cert_ders.append(cert_der)
        parsed_asn1 = asn1_x509.Certificate.load(cert_der)
        sid_key = (
            parsed_asn1["tbs_certificate"]["issuer"].dump(),
            int(parsed_asn1["tbs_certificate"]["serial_number"].native),
        )
        cert_map[sid_key] = cert_der

    for signer_info in signer_infos:
        sid = signer_info["sid"]
        matched_der: bytes | None = None
        if sid.name == "issuer_and_serial_number":
            key = (
                sid.chosen["issuer"].dump(),
                int(sid.chosen["serial_number"].native),
            )
            matched_der = cert_map.get(key)
        if matched_der is None and len(all_cert_ders) == 1:
            matched_der = all_cert_ders[0]
        if matched_der is None:
            continue

        digest_oid = str(signer_info["digest_algorithm"]["algorithm"].dotted)
        digest_info = _HASH_BY_OID.get(digest_oid)
        if digest_info is None:
            continue
        hash_name, hash_cls = digest_info

        signed_attrs = signer_info["signed_attrs"]
        if signed_attrs.native is not None:
            expected_md: bytes | None = None
            for attr in signed_attrs:
                if str(attr["type"].dotted) == "1.2.840.113549.1.9.4":
                    expected_md = bytes(attr["values"][0].native)
                    break
            if expected_md is None or hashlib.new(hash_name, sf_bytes).digest() != expected_md:
                return None
            # CMS requires DER SET OF (tag 0x31) when verifying signedAttrs
            attrs_der = bytearray(signed_attrs.dump())
            attrs_der[0] = 0x31
            data_to_verify = bytes(attrs_der)
        else:
            data_to_verify = sf_bytes

        try:
            cert_obj = x509.load_der_x509_certificate(matched_der)
            pub_key = cert_obj.public_key()
        except Exception:
            return None

        sig_algo = str(signer_info["signature_algorithm"]["algorithm"].dotted)
        signature = bytes(signer_info["signature"].native)

        key_family: str | None = None
        if isinstance(pub_key, rsa.RSAPublicKey):
            key_family = "rsa_pkcs1"
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            key_family = "ecdsa"
        elif isinstance(pub_key, dsa.DSAPublicKey):
            key_family = "dsa"
        if key_family is None or sig_algo == "unsupported":
            continue

        if _verify_sig_bytes(pub_key, key_family, hash_cls, signature, data_to_verify):
            return hashlib.sha256(matched_der).hexdigest().lower()
    return None


def _verify_v1_jar(apk_path: Path) -> SignatureVerificationResult:
    """Verify JAR/v1 APK signature (PKCS#7, .SF, MANIFEST.MF, and all ZIP entries)."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = zf.namelist()
            name_by_upper = {n.upper(): n for n in names}

            sig_pairs: list[tuple[str, str]] = []
            for n in names:
                upper = n.upper()
                if upper.startswith("META-INF/") and upper.count("/") == 1 and upper.endswith(
                    (".RSA", ".DSA", ".EC")
                ):
                    stem = n.rsplit(".", 1)[0]
                    sf_name = name_by_upper.get((stem + ".SF").upper())
                    if sf_name:
                        sig_pairs.append((n, sf_name))

            if not sig_pairs:
                return SignatureVerificationResult(
                    status="unsigned", reason="No v1/v2/v3 signatures found."
                )

            manifest_name = name_by_upper.get("META-INF/MANIFEST.MF")
            if manifest_name is None:
                return SignatureVerificationResult(
                    status="invalid", scheme="v1", reason="Missing META-INF/MANIFEST.MF."
                )
            manifest_bytes = zf.read(manifest_name)
            _, manifest_entries = _parse_manifest_sections(manifest_bytes)

            verified_certs: list[str] = []
            for sig_name, sf_name in sig_pairs:
                sf_bytes = zf.read(sf_name)
                sf_main, _ = _parse_manifest_sections(sf_bytes)

                # Reject stripped v2/v3 signatures indicated by X-Android-APK-Signed.
                apk_signed_hdr = sf_main.get("X-Android-APK-Signed", "")
                if any(tok.strip() in {"2", "3"} for tok in apk_signed_hdr.split(",") if tok.strip()):
                    return SignatureVerificationResult(
                        status="invalid",
                        scheme="v1",
                        reason="X-Android-APK-Signed requires v2/v3 block which is missing.",
                    )

                cert_sha = _verify_cms_signature(zf.read(sig_name), sf_bytes)
                if cert_sha is None:
                    return SignatureVerificationResult(
                        status="invalid",
                        scheme="v1",
                        reason=f"CMS signature verification failed for {sig_name}.",
                    )

                # Verify MANIFEST.MF digest against .SF header
                manifest_checked = False
                for hdr_name, algo in (
                    ("SHA-256-Digest-Manifest", "sha256"),
                    ("SHA-512-Digest-Manifest", "sha512"),
                    ("SHA1-Digest-Manifest", "sha1"),
                    ("SHA-1-Digest-Manifest", "sha1"),
                ):
                    expected_b64 = sf_main.get(hdr_name)
                    if expected_b64:
                        actual_b64 = base64.b64encode(
                            hashlib.new(algo, manifest_bytes).digest()
                        ).decode("ascii")
                        if actual_b64 != expected_b64:
                            return SignatureVerificationResult(
                                status="invalid",
                                scheme="v1",
                                reason="MANIFEST.MF digest mismatch against .SF.",
                            )
                        manifest_checked = True
                        break

                if not manifest_checked:
                    return SignatureVerificationResult(
                        status="unverifiable",
                        scheme="v1",
                        reason="No supported manifest digest header in .SF.",
                    )

                if cert_sha not in verified_certs:
                    verified_certs.append(cert_sha)

            # Verify every non-META-INF file entry in the ZIP matches MANIFEST.MF
            for n in names:
                if n.endswith("/") or n.upper().startswith("META-INF/"):
                    continue
                entry_headers = manifest_entries.get(n)
                if entry_headers is None:
                    return SignatureVerificationResult(
                        status="invalid",
                        scheme="v1",
                        reason=f"Unsigned ZIP entry not in MANIFEST.MF: {n}",
                    )
                entry_bytes = zf.read(n)
                digest_ok = False
                for hdr_name, algo in (
                    ("SHA-256-Digest", "sha256"),
                    ("SHA-512-Digest", "sha512"),
                    ("SHA1-Digest", "sha1"),
                    ("SHA-1-Digest", "sha1"),
                ):
                    expected_b64 = entry_headers.get(hdr_name)
                    if expected_b64:
                        actual_b64 = base64.b64encode(
                            hashlib.new(algo, entry_bytes).digest()
                        ).decode("ascii")
                        if actual_b64 != expected_b64:
                            return SignatureVerificationResult(
                                status="invalid",
                                scheme="v1",
                                reason=f"Digest mismatch for ZIP entry: {n}",
                            )
                        digest_ok = True
                        break
                if not digest_ok:
                    return SignatureVerificationResult(
                        status="invalid",
                        scheme="v1",
                        reason=f"Missing digest in MANIFEST.MF for: {n}",
                    )

            return SignatureVerificationResult(
                status="verified",
                scheme="v1",
                signer_cert_sha256_list=verified_certs,
            )
    except Exception as exc:
        return SignatureVerificationResult(
            status="invalid", scheme="v1", reason=f"v1 verification error: {exc}"
        )


def verify_apk_signature(apk_path: str | Path) -> SignatureVerificationResult:
    """Cryptographically verify an APK's v3, v2, or v1 signature."""
    path = Path(apk_path)
    if not path.is_file():
        return SignatureVerificationResult(
            status="unverifiable", reason="APK file not found."
        )

    try:
        raw = path.read_bytes()
        mv = memoryview(raw)
        eocd_offset, cd_offset, _ = _find_eocd(mv)
        block_info = _extract_signing_block_pairs(mv, cd_offset)
    except Exception as exc:
        return SignatureVerificationResult(
            status="invalid", reason=f"Malformed APK/ZIP structure: {exc}"
        )

    if block_info is not None:
        signing_block_start, pairs = block_info
        if _APK_SIG_V3_BLOCK_ID in pairs:
            return _verify_v2_or_v3_block(
                mv,
                signing_block_start,
                cd_offset,
                eocd_offset,
                pairs[_APK_SIG_V3_BLOCK_ID],
                "v3",
            )
        if _APK_SIG_V2_BLOCK_ID in pairs:
            return _verify_v2_or_v3_block(
                mv,
                signing_block_start,
                cd_offset,
                eocd_offset,
                pairs[_APK_SIG_V2_BLOCK_ID],
                "v2",
            )

    return _verify_v1_jar(path)
