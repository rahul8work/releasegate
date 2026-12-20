"""APK/AAB signing inspection and optional verification.

Strategy:

* When Android build-tools ``apksigner`` is found (``ANDROID_HOME`` /
  ``ANDROID_SDK_ROOT`` / PATH), APKs are verified cryptographically and signer
  details are parsed from its output.
* When a JDK ``jarsigner`` is available, AAB JAR signatures are verified.
* Otherwise a dependency-free structural fallback extracts signer certificates
  from the APK Signing Block (v2/v3), META-INF PKCS#7 blocks (v1/JAR) and DER
  X.509 certificates, and reports schemes without claiming cryptographic
  verification. Debug-certificate and allowlist rules still work because they
  are based on the extracted certificate identities.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .policy import normalize_digest

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIG_SCHEME_V2_ID = 0x7109871A
APK_SIG_SCHEME_V3_ID = 0xF05368C0
APK_SIG_SCHEME_V31_ID = 0x1B93AD61

DEBUG_SUBJECT_RE = re.compile(r"(?:^|,\s*)CN=Android Debug(?:,|$)", re.IGNORECASE)


@dataclass
class SignerCert:
    subject: str
    sha256: str
    sha1: str = ""
    issuer: str = ""
    not_before: str | None = None
    not_after: str | None = None
    is_debug: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "sha256": self.sha256,
            "sha1": self.sha1,
            "issuer": self.issuer,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "is_debug": self.is_debug,
        }


@dataclass
class SigningInfo:
    present: bool = False
    verified: bool | None = None  # True / False / None (structural only)
    verification_tool: str | None = None  # apksigner | jarsigner | structural
    verification_error: str | None = None
    schemes: list[str] = field(default_factory=list)
    certs: list[SignerCert] = field(default_factory=list)
    v1_entries: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "present": self.present,
            "verified": self.verified,
            "verification_tool": self.verification_tool,
            "verification_error": self.verification_error,
            "schemes": list(self.schemes),
            "certs": [c.to_dict() for c in self.certs],
            "v1_entries": list(self.v1_entries),
            "notes": list(self.notes),
        }


# ---------------------------------------------------------------------------
# Minimal DER / X.509 parsing
# ---------------------------------------------------------------------------

class DerError(ValueError):
    pass


def _der_read_tlv(data: bytes, pos: int, end: int) -> tuple[int, int, int, int, int]:
    """Return (tag, tlv_start, content_start, content_end, next_pos)."""
    if pos >= end:
        raise DerError("Unexpected end of DER data")
    tlv_start = pos
    tag = data[pos]
    pos += 1
    if tag & 0x1F == 0x1F:
        while pos < end and data[pos] & 0x80:
            pos += 1
        pos += 1
    if pos >= end:
        raise DerError("Truncated DER tag/length")
    first = data[pos]
    pos += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise DerError("Indefinite length is not valid DER")
    else:
        nbytes = first & 0x7F
        if nbytes > 4 or pos + nbytes > end:
            raise DerError("Invalid DER length")
        length = int.from_bytes(data[pos:pos + nbytes], "big")
        pos += nbytes
    content_start = pos
    content_end = pos + length
    if content_end > end:
        raise DerError("DER content exceeds bounds")
    return tag, tlv_start, content_start, content_end, content_end


def _der_children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int, int]]:
    children = []
    pos = start
    while pos < end:
        tlv = _der_read_tlv(data, pos, end)
        children.append(tlv)
        pos = tlv[4]
    return children


def _der_oid(content: bytes) -> str:
    if not content:
        return ""
    first = content[0]
    parts = [first // 40, first % 40]
    value = 0
    for b in content[1:]:
        value = (value << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


_OID_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "EMAILADDRESS",
}


def _decode_dir_string(tag: int, content: bytes) -> str:
    try:
        if tag == 0x1E:  # BMPString
            return content.decode("utf-16-be", errors="replace")
        if tag == 0x1C:  # UniversalString
            return content.decode("utf-32-be", errors="replace")
        if tag in (0x14, 0x13, 0x16, 0x1A):  # T61/Printable/IA5/Visible
            return content.decode("latin-1")
        return content.decode("utf-8", errors="replace")
    except Exception:
        return content.hex()


def _der_name(data: bytes, start: int, end: int) -> str:
    parts: list[str] = []
    for rdn_tag, _, rdn_cs, rdn_ce, _ in _der_children(data, start, end):
        if rdn_tag != 0x31:  # SET
            continue
        for atv_tag, _, atv_cs, atv_ce, _ in _der_children(data, rdn_cs, rdn_ce):
            if atv_tag != 0x30:
                continue
            atv = _der_children(data, atv_cs, atv_ce)
            if len(atv) < 2:
                continue
            oid = _der_oid(data[atv[0][2]:atv[0][3]])
            val = _decode_dir_string(atv[1][0], data[atv[1][2]:atv[1][3]])
            parts.append(f"{_OID_NAMES.get(oid, oid)}={val}")
    return ", ".join(parts)


def _der_time(tag: int, content: bytes) -> str:
    s = content.decode("ascii", errors="replace")
    try:
        if tag == 0x17 and len(s) >= 13 and s.endswith("Z"):
            yy = int(s[0:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            return f"{year:04d}-{s[2:4]}-{s[4:6]}T{s[6:8]}:{s[8:10]}:{s[10:12]}Z"
        if tag == 0x18 and len(s) >= 15 and s.endswith("Z"):
            return f"{s[0:4]}-{s[4:6]}-{s[6:8]}T{s[8:10]}:{s[10:12]}:{s[12:14]}Z"
    except ValueError:
        pass
    return s


def parse_x509_certificate(der: bytes) -> SignerCert:
    """Parse the fields ReleaseGate needs from a DER X.509 certificate."""
    tag, tlv_start, cs, ce, nxt = _der_read_tlv(der, 0, len(der))
    if tag != 0x30:
        raise DerError("Certificate is not a DER SEQUENCE")
    top = _der_children(der, cs, ce)
    if not top or top[0][0] != 0x30:
        raise DerError("Certificate has no tbsCertificate")
    tbs_cs, tbs_ce = top[0][2], top[0][3]
    fields = _der_children(der, tbs_cs, tbs_ce)
    idx = 0
    if fields and fields[0][0] == 0xA0:  # explicit version
        idx = 1
    # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    if len(fields) < idx + 6:
        raise DerError("tbsCertificate is missing required fields")
    issuer_tlv = fields[idx + 2]
    validity_tlv = fields[idx + 3]
    subject_tlv = fields[idx + 4]
    issuer = _der_name(der, issuer_tlv[2], issuer_tlv[3])
    subject = _der_name(der, subject_tlv[2], subject_tlv[3])
    not_before = not_after = None
    try:
        validity = _der_children(der, validity_tlv[2], validity_tlv[3])
        if len(validity) >= 2:
            not_before = _der_time(validity[0][0], der[validity[0][2]:validity[0][3]])
            not_after = _der_time(validity[1][0], der[validity[1][2]:validity[1][3]])
    except DerError:
        pass
    full = der[tlv_start:nxt]
    return SignerCert(
        subject=subject,
        issuer=issuer,
        sha256=hashlib.sha256(full).hexdigest(),
        sha1=hashlib.sha1(full).hexdigest(),
        not_before=not_before,
        not_after=not_after,
        is_debug=bool(DEBUG_SUBJECT_RE.search(subject)),
    )


def parse_pkcs7_certificates(der: bytes) -> list[SignerCert]:
    """Extract all X.509 certificates from a DER PKCS#7 SignedData structure."""
    certs: list[SignerCert] = []
    try:
        tag, _, cs, ce, _ = _der_read_tlv(der, 0, len(der))
        if tag != 0x30:
            return certs
        content_info = _der_children(der, cs, ce)
        # ContentInfo: OID, [0] EXPLICIT SignedData
        explicit = [c for c in content_info if c[0] == 0xA0]
        if not explicit:
            return certs
        sd_tag, _, sd_cs, sd_ce, _ = _der_read_tlv(der, explicit[0][2], explicit[0][3])
        if sd_tag != 0x30:
            return certs
        sd_children = _der_children(der, sd_cs, sd_ce)
        # SignedData: version, digestAlgorithms, encapContentInfo, [0] certificates, ...
        cert_set = None
        for child in sd_children[3:]:
            if child[0] == 0xA0:
                cert_set = child
                break
        if cert_set is None:
            return certs
        for ctag, cstart, ccs, cce, cnxt in _der_children(der, cert_set[2], cert_set[3]):
            if ctag != 0x30:
                continue
            try:
                certs.append(parse_x509_certificate(der[cstart:cnxt]))
            except DerError:
                continue
    except DerError:
        return certs
    return certs


# ---------------------------------------------------------------------------
# APK Signing Block and ZIP signature parsing
# ---------------------------------------------------------------------------

def _read_lp(buf: bytes, pos: int) -> tuple[bytes, int]:
    if pos + 4 > len(buf):
        raise ValueError("length-prefixed field truncated")
    length = struct.unpack_from("<I", buf, pos)[0]
    pos += 4
    if pos + length > len(buf):
        raise ValueError("length-prefixed field exceeds buffer")
    return buf[pos:pos + length], pos + length


def read_apk_signing_block_pairs(path: str | Path) -> dict[int, bytes]:
    """Return {id: value} pairs from the APK Signing Block, or {} if absent."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            tail_len = min(size, 22 + 65535)
            fh.seek(size - tail_len)
            tail = fh.read(tail_len)
            eocd_rel = tail.rfind(b"PK\x05\x06")
            if eocd_rel == -1:
                return {}
            eocd_abs = size - tail_len + eocd_rel
            if eocd_abs + 20 > size:
                return {}
            cd_offset = struct.unpack_from("<I", tail, eocd_rel + 16)[0]
            if cd_offset < 32 or cd_offset > size:
                return {}
            fh.seek(cd_offset - 24)
            footer = fh.read(24)
            if len(footer) < 24 or footer[8:24] != APK_SIG_BLOCK_MAGIC:
                return {}
            block_size = struct.unpack_from("<Q", footer, 0)[0]
            total_size = block_size + 8
            block_start = cd_offset - total_size
            if total_size < 32 or block_start < 0 or block_size > 512 * 1024 * 1024:
                return {}
            fh.seek(block_start)
            block = fh.read(total_size)
        if len(block) != total_size:
            return {}
        pairs: dict[int, bytes] = {}
        pos = 8  # skip uint64 size at block start
        end = total_size - 24
        while pos + 12 <= end:
            pair_len = struct.unpack_from("<Q", block, pos)[0]
            if pair_len < 4 or pos + 8 + pair_len > end:
                break
            pair_id = struct.unpack_from("<I", block, pos + 8)[0]
            pairs[pair_id] = block[pos + 12:pos + 8 + pair_len]
            pos += 8 + pair_len
        return pairs
    except (OSError, struct.error, ValueError):
        return {}


def _certs_from_scheme_block(value: bytes, is_v3: bool) -> list[SignerCert]:
    certs: list[SignerCert] = []
    try:
        signers_seq, _ = _read_lp(value, 0)
    except ValueError:
        return certs
    pos = 0
    while pos + 4 <= len(signers_seq):
        try:
            signer, pos = _read_lp(signers_seq, pos)
        except ValueError:
            break
        try:
            sp = 0
            signed_data, sp = _read_lp(signer, sp)
            # (v3 signer: minSdk, maxSdk follow the signed data)
            # signatures and public key are not needed for certificate extraction.
            dp = 0
            digests, dp = _read_lp(signed_data, dp)
            _ = digests
            certs_seq, dp = _read_lp(signed_data, dp)
            cp = 0
            while cp + 4 <= len(certs_seq):
                cert_der, cp = _read_lp(certs_seq, cp)
                try:
                    certs.append(parse_x509_certificate(cert_der))
                except DerError:
                    continue
        except ValueError:
            continue
    return certs


def _dedupe_certs(certs: list[SignerCert]) -> list[SignerCert]:
    seen: set[str] = set()
    out: list[SignerCert] = []
    for cert in certs:
        if cert.sha256 and cert.sha256 not in seen:
            seen.add(cert.sha256)
            out.append(cert)
    return out


def _v1_from_zip(zf: zipfile.ZipFile) -> tuple[list[str], list[SignerCert]]:
    entries: list[str] = []
    certs: list[SignerCert] = []
    for info in zf.infolist():
        name = info.filename
        if not name.startswith("META-INF/") or "/" in name[len("META-INF/"):]:
            continue
        if name.upper().endswith((".RSA", ".DSA", ".EC")):
            entries.append(name)
            try:
                certs.extend(parse_pkcs7_certificates(zf.read(info)))
            except Exception:
                continue
    return entries, _dedupe_certs(certs)


def _structural_apk(path: str | Path) -> SigningInfo:
    info = SigningInfo(verification_tool="structural", verified=None)
    try:
        with zipfile.ZipFile(path) as zf:
            v1_entries, v1_certs = _v1_from_zip(zf)
    except (zipfile.BadZipFile, OSError):
        v1_entries, v1_certs = [], []
    info.v1_entries = v1_entries
    pairs = read_apk_signing_block_pairs(path)
    certs: list[SignerCert] = list(v1_certs)
    schemes: list[str] = []
    if v1_entries:
        schemes.append("v1")
    if APK_SIG_SCHEME_V2_ID in pairs:
        schemes.append("v2")
        certs.extend(_certs_from_scheme_block(pairs[APK_SIG_SCHEME_V2_ID], is_v3=False))
    if APK_SIG_SCHEME_V3_ID in pairs:
        schemes.append("v3")
        certs.extend(_certs_from_scheme_block(pairs[APK_SIG_SCHEME_V3_ID], is_v3=True))
    if APK_SIG_SCHEME_V31_ID in pairs:
        schemes.append("v3.1")
        certs.extend(_certs_from_scheme_block(pairs[APK_SIG_SCHEME_V31_ID], is_v3=True))
    info.schemes = schemes
    info.certs = _dedupe_certs(certs)
    info.present = bool(schemes or info.certs)
    info.notes.append(
        "apksigner was not available: signature presence, schemes and certificates were inspected "
        "structurally; install Android build-tools for cryptographic verification"
    )
    return info


# ---------------------------------------------------------------------------
# External tool discovery
# ---------------------------------------------------------------------------

def _find_android_sdk_roots() -> list[Path]:
    roots: list[Path] = []
    for env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        value = os.environ.get(env)
        if value:
            roots.append(Path(value).expanduser())
    roots.extend([
        Path.home() / "Library" / "Android" / "sdk",
        Path.home() / "Android" / "Sdk",
        Path("/opt/android-sdk"),
        Path("/usr/local/lib/android/sdk"),
    ])
    unique: list[Path] = []
    for r in roots:
        if r not in unique:
            unique.append(r)
    return unique


def _version_key(name: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", name)
    return tuple(int(n) for n in nums) if nums else (0,)


def find_apksigner() -> str | None:
    override = os.environ.get("RELEASEGATE_APKSIGNER")
    if override and Path(override).exists():
        return override
    for root in _find_android_sdk_roots():
        bt = root / "build-tools"
        if bt.is_dir():
            versions = sorted((p for p in bt.iterdir() if p.is_dir()), key=lambda p: _version_key(p.name), reverse=True)
            for version_dir in versions:
                candidate = version_dir / "apksigner"
                if candidate.exists() and os.access(candidate, os.X_OK):
                    return str(candidate)
    which = shutil.which("apksigner")
    return which


def _find_java_tool(name: str) -> str | None:
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        candidate = Path(java_home) / "bin" / name
        if candidate.exists() and os.access(candidate, os.X_OK):
            return str(candidate)
    which = shutil.which(name)
    if which and not which.startswith("/usr/bin/"):
        return which
    # /usr/bin/jarsigner on macOS is a stub when no JDK is installed; still return if /usr/bin/java works.
    return which


# ---------------------------------------------------------------------------
# apksigner verification
# ---------------------------------------------------------------------------

_TOOL_FAILURE_MARKERS = (
    "unable to locate a java runtime",
    "java_home is not set",
    "no java runtime",
    "no such file or directory",
    "permission denied",
    "could not find or load main class",
    "unsupportedclassversionerror",
)


def _parse_apksigner_output(stdout: str) -> tuple[bool, list[str], list[SignerCert]]:
    verified = any(line.strip() == "Verifies" for line in stdout.splitlines())
    schemes: list[str] = []
    c1 = re.search(r"Verified using v1 scheme \(JAR signing\):\s*(true|false)", stdout)
    c2 = re.search(r"Verified using v2 scheme \(APK Signature Scheme v2\):\s*(true|false)", stdout)
    c3 = re.search(r"Verified using v3 scheme \(APK Signature Scheme v3\):\s*(true|false)", stdout)
    c31 = re.search(r"Verified using v3\.1 scheme \(APK Signature Scheme v3\.1\):\s*(true|false)", stdout)
    if c1 and c1.group(1) == "true":
        schemes.append("v1")
    if c2 and c2.group(1) == "true":
        schemes.append("v2")
    if c3 and c3.group(1) == "true":
        schemes.append("v3")
    if c31 and c31.group(1) == "true":
        schemes.append("v3.1")

    # apksigner output formats vary across build-tools versions:
    #   old: "Signer #1 certificate DN: CN=..."
    #   new: "V3.0 Signer: certificate DN: CN=..." (and V3.1 / V3.2 blocks for rotation)
    # Parse line-by-line so both shapes and multi-signer outputs are handled.
    dn_re = re.compile(r"certificate DN:\s*(.+)$")
    sha256_re = re.compile(r"certificate SHA-256 digest:\s*([0-9a-fA-F:]+)")
    sha1_re = re.compile(r"certificate SHA-1 digest:\s*([0-9a-fA-F:]+)")
    raw_certs: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in stdout.splitlines():
        line = line.strip()
        m = dn_re.search(line)
        if m:
            current = {"subject": m.group(1).strip(), "sha256": "", "sha1": ""}
            raw_certs.append(current)
            continue
        m = sha256_re.search(line)
        if m and current is not None:
            current["sha256"] = normalize_digest(m.group(1))
            continue
        m = sha1_re.search(line)
        if m and current is not None:
            current["sha1"] = normalize_digest(m.group(1))
            continue
    certs: list[SignerCert] = []
    seen: set[tuple[str, str]] = set()
    for rc in raw_certs:
        dn = rc["subject"]
        digest = rc["sha256"]
        if not dn and not digest:
            continue
        key = (dn, digest)
        if key in seen:
            continue
        seen.add(key)
        certs.append(SignerCert(
            subject=dn,
            sha256=digest,
            sha1=rc["sha1"],
            is_debug=bool(DEBUG_SUBJECT_RE.search(dn)) if dn else False,
        ))
    return verified, schemes, certs


def _verify_apk_with_apksigner(path: str | Path, tool: str, min_sdk: int | None) -> SigningInfo | None:
    """Return SigningInfo parsed from apksigner, or None when the tool cannot run."""
    cmd = [tool, "verify", "--verbose", "--print-certs"]
    if min_sdk is not None and min_sdk >= 1:
        cmd += ["--min-sdk-version", str(min_sdk)]
    cmd.append(str(path))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None
    stdout, stderr = proc.stdout or "", proc.stderr or ""
    combined = (stdout + "\n" + stderr).lower()
    if proc.returncode != 0 and any(marker in combined for marker in _TOOL_FAILURE_MARKERS) \
            and "does not verify" not in combined and "missing meta-inf" not in combined \
            and "no apk signature" not in combined and "not signed" not in combined:
        return None
    info = SigningInfo(verification_tool="apksigner")
    verified, schemes, certs = _parse_apksigner_output(stdout)
    info.verified = bool(verified and proc.returncode == 0)
    info.schemes = schemes
    info.certs = certs
    info.present = info.verified or bool(certs)
    if not info.verified:
        # apksigner failed because the APK is unsigned or verification failed.
        err_lines = [ln.strip() for ln in (stderr + "\n" + stdout).splitlines() if ln.strip()]
        # Prefer lines starting with ERROR or DOES NOT VERIFY
        picked = [ln for ln in err_lines if ln.startswith(("ERROR", "DOES NOT VERIFY", "Failed"))]
        info.verification_error = "; ".join(picked[:3]) if picked else (" | ".join(err_lines[-3:])[:400] or f"apksigner exited {proc.returncode}")
        # apksigner does not print scheme/certificate details on failure. Extract signer
        # identity structurally so debug-cert, allowlist and scheme rules give complete
        # diagnostics alongside the failed verification.
        if not info.schemes and not info.certs:
            structural = _structural_apk(path)
            info.schemes = structural.schemes
            info.certs = structural.certs
            info.v1_entries = structural.v1_entries
            info.present = structural.present or info.present
    return info


# ---------------------------------------------------------------------------
# AAB / JAR signature verification
# ---------------------------------------------------------------------------

def _structural_jar_signature(path: str | Path) -> SigningInfo:
    info = SigningInfo(verification_tool="structural", verified=None)
    try:
        with zipfile.ZipFile(path) as zf:
            entries, certs = _v1_from_zip(zf)
    except (zipfile.BadZipFile, OSError):
        entries, certs = [], []
    info.v1_entries = entries
    info.certs = certs
    info.schemes = ["jar"] if entries else []
    info.present = bool(entries)
    info.notes.append(
        "jarsigner was not available: JAR signature files and signer certificates were inspected "
        "structurally; install a JDK for cryptographic verification"
    )
    return info


def _verify_aab_with_jarsigner(path: str | Path, tool: str) -> SigningInfo | None:
    try:
        proc = subprocess.run([tool, "-verify", str(path)], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    stdout, stderr = proc.stdout or "", proc.stderr or ""
    combined = stdout + "\n" + stderr
    low = combined.lower()
    if proc.returncode != 0 and any(marker in low for marker in ("unable to locate a java runtime", "could not find or load main class", "no such file or directory")):
        return None
    structural = _structural_jar_signature(path)
    info = SigningInfo(verification_tool="jarsigner")
    info.v1_entries = structural.v1_entries
    info.certs = structural.certs
    info.schemes = structural.schemes
    if proc.returncode == 0 and "jar verified" in low and "jar is unsigned" not in low:
        info.verified = True
        info.present = True
    elif "jar is unsigned" in low or "does not verify" in low or "treated as unsigned" in low or proc.returncode != 0:
        info.verified = False
        info.present = bool(structural.v1_entries)
        lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]
        info.verification_error = " | ".join(lines[:4])[:400] if lines else f"jarsigner exited {proc.returncode}"
    else:
        # jar verified with warnings counted as success
        info.verified = "jar verified" in low
        info.present = info.verified or bool(structural.v1_entries)
        if not info.verified:
            info.verification_error = "jarsigner did not report 'jar verified'"
    return info


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------

def inspect_apk_signature(path: str | Path, min_sdk: int | None = None) -> SigningInfo:
    tool = find_apksigner()
    info: SigningInfo | None = None
    tool_note: str | None = None
    if tool:
        info = _verify_apk_with_apksigner(path, tool, min_sdk)
        if info is None:
            tool_note = f"apksigner at {tool} could not run (Java runtime unavailable or tool error); used structural fallback"
    if info is None:
        info = _structural_apk(path)
        if tool_note:
            info.notes.append(tool_note)
    # Ensure v1 entries are known even when apksigner succeeded (for reporting completeness).
    if info.verification_tool == "apksigner":
        try:
            with zipfile.ZipFile(path) as zf:
                entries, _ = _v1_from_zip(zf)
            info.v1_entries = entries
        except (zipfile.BadZipFile, OSError):
            pass
    # If apksigner verified using v1 scheme only, schemes already contain v1.
    return info


def inspect_aab_signature(path: str | Path) -> SigningInfo:
    tool = _find_java_tool("jarsigner")
    info: SigningInfo | None = None
    tool_note: str | None = None
    if tool:
        info = _verify_aab_with_jarsigner(path, tool)
        if info is None:
            tool_note = f"jarsigner at {tool} could not run (Java runtime unavailable or tool error); used structural fallback"
    if info is None:
        info = _structural_jar_signature(path)
        if tool_note:
            info.notes.append(tool_note)
    return info
