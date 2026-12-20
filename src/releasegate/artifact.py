"""APK/AAB artifact inspection: manifest, signing, DEX, native libs, composition and string scans."""

from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .axml import AxmlError, parse_axml
from .dex import DexError, DexFile, parse_dex
from .manifest import (
    collect_string_values,
    get_app_id,
    get_compile_sdk,
    get_sdk_info,
    get_version_code,
    get_version_code_raw,
    get_version_name,
)
from .policy import normalize_digest
from .protoxml import ProtoXmlError, parse_proto_xml
from .signing import SigningInfo, inspect_aab_signature, inspect_apk_signature
from .trackers import TRACKERS
from .xmlmodel import XmlElement, to_int

MAX_TEXT_SCAN_BYTES = 4 * 1024 * 1024
MAX_RESOURCE_SCAN_BYTES = 24 * 1024 * 1024

TEXT_EXTENSIONS = {
    ".json", ".txt", ".xml", ".js", ".mjs", ".cjs", ".html", ".htm", ".css", ".properties",
    ".yaml", ".yml", ".csv", ".md", ".cfg", ".conf", ".ini", ".env", ".tsv", ".graphql",
    ".s", ".smali", ".jsx", ".ts", ".vue", ".mustache", ".hbs", ".ftl", ".tmpl", ".pem",
}
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".so", ".dex", ".arsc", ".ttf",
    ".otf", ".woff", ".woff2", ".eot", ".ogg", ".mp3", ".mp4", ".m4a", ".wav", ".flac", ".webm",
    ".mkv", ".zip", ".aab", ".apk", ".jar", ".class", ".tflite", ".bin", ".dat", ".db", ".sqlite",
    ".wasm", ".dll", ".dylib", ".a", ".o", ".pdf", ".swf", ".pak", ".bc", ".pt", ".onnx", ".pb",
}
PROHIBITED_BASENAME_RE = re.compile(
    r"(?:^|/)(?:[^/]*\.(?:jks|keystore|p12|pfx|bks|ppk)|(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?!\.pub)|"
    r"local\.properties|secrets\.properties|\.netrc|\.env(?:\.[^/]*)?)$",
    re.IGNORECASE,
)

BUILTIN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe_live_secret_key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    ("google_oauth_client_secret", re.compile(r"\bGOCSPX-[0-9A-Za-z_\-]{20,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
)

HTTP_URL_RE = re.compile(r"http://[^\s\"'<>()\\{}\[\]`]+")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "10.0.2.2", "[::1]", "::1"}

DEBUG_LIB_PREFIXES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("JUnit", ("Lorg/junit/", "Ljunit/framework/", "Lorg/testng/")),
    ("AndroidX Test", ("Landroidx/test/",)),
    ("MockK", ("Lio/mockk/",)),
    ("Mockito", ("Lorg/mockito/",)),
    ("Kotlin Test", ("Lkotlin/test/",)),
    ("LeakCanary", ("Lleakcanary/", "Lcom/squareup/leakcanary/")),
    ("Chucker", ("Lcom/chuckerteam/chucker/",)),
)


class ArtifactError(ValueError):
    """Raised when an artifact cannot be opened or fundamentally inspected."""


@dataclass
class ScanConfig:
    placeholder_patterns: list[str] = field(default_factory=list)
    http_url_allowlist: list[str] = field(default_factory=list)
    extra_secret_patterns: list[str] = field(default_factory=list)


@dataclass
class NativeLibInfo:
    module: str | None
    abi: str
    name: str
    entry: str
    size: int
    stored: bool
    zip_data_offset: int | None
    zip_aligned_16k: bool | None
    elf_class: int | None
    load_aligns: list[int]
    min_load_align: int | None
    elf_ok: bool | None
    zip_ok: bool | None

    @property
    def aligned(self) -> bool:
        # Require both ELF LOAD alignment (when parseable) and ZIP alignment of stored libs.
        elf_pass = self.elf_ok if self.elf_ok is not None else True
        zip_pass = self.zip_ok if self.zip_ok is not None else True
        return elf_pass and zip_pass

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "abi": self.abi,
            "name": self.name,
            "entry": self.entry,
            "size": self.size,
            "stored": self.stored,
            "zip_aligned_16k": self.zip_aligned_16k,
            "elf_class": self.elf_class,
            "min_load_align": self.min_load_align,
            "load_aligns": self.load_aligns,
            "elf_ok": self.elf_ok,
            "zip_ok": self.zip_ok,
            "aligned": self.aligned,
        }


@dataclass
class ArtifactInfo:
    path: str
    type: str  # "apk" | "aab"
    size_bytes: int
    sha256: str
    entries_count: int
    manifest: XmlElement
    manifest_source: str
    signing: SigningInfo
    # identity / sdk
    app_id: str | None = None
    version_code: int | None = None
    version_code_raw: Any = None
    version_name: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    min_sdk_raw: Any = None
    target_sdk_raw: Any = None
    compile_sdk: int | None = None
    # composition
    framework: str = "native-android"
    is_flutter: bool = False
    flutter_debug_kernel_blob: bool = False
    compose: bool = False
    abis: list[str] = field(default_factory=list)
    native_libs: list[NativeLibInfo] = field(default_factory=list)
    baseline_profile_packaged: bool = False
    baseline_profile_entries: list[str] = field(default_factory=list)
    feature_modules: list[str] = field(default_factory=list)
    modules: list[str] = field(default_factory=list)
    # dex
    dex_files: list[str] = field(default_factory=list)
    dex_versions: list[str] = field(default_factory=list)
    dex_uncompressed_bytes: int = 0
    class_count: int = 0
    method_count: int = 0
    string_count: int = 0
    dex_parse_errors: list[str] = field(default_factory=list)
    app_class_count: int = 0
    app_class_samples: list[str] = field(default_factory=list)
    # inventories
    trackers: dict[str, dict[str, Any]] = field(default_factory=dict)
    debug_libs: dict[str, dict[str, Any]] = field(default_factory=dict)
    prohibited_files: list[str] = field(default_factory=list)
    # string scans
    secrets: list[dict[str, Any]] = field(default_factory=list)
    secret_count: int = 0
    http_urls: list[dict[str, Any]] = field(default_factory=list)
    http_url_count: int = 0
    placeholders: list[dict[str, Any]] = field(default_factory=list)
    placeholder_count: int = 0
    scanned_text_files: int = 0
    inspection_notes: list[str] = field(default_factory=list)

    @property
    def size_mb(self) -> float:
        return self.size_bytes / (1024 * 1024)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "type": self.type,
            "size_bytes": self.size_bytes,
            "size_mb": round(self.size_mb, 2),
            "sha256": self.sha256,
            "package": self.app_id,
            "version_code": self.version_code,
            "version_name": self.version_name,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "compile_sdk": self.compile_sdk,
            "framework": self.framework,
            "compose": self.compose,
            "abis": list(self.abis),
            "native_libs_count": len(self.native_libs),
            "dex_file_count": len(self.dex_files),
            "dex_size_mb": round(self.dex_uncompressed_bytes / (1024 * 1024), 2),
            "class_count": self.class_count,
            "trackers": {k: {"name": v["name"], "category": v["category"]} for k, v in self.trackers.items()},
            "baseline_profile_packaged": self.baseline_profile_packaged,
            "feature_modules": list(self.feature_modules),
            "signing": self.signing.to_dict(),
        }

    def to_detail_dict(self) -> dict[str, Any]:
        data = self.to_summary_dict()
        data.update({
            "modules": list(self.modules),
            "entries_count": self.entries_count,
            "dex_files": list(self.dex_files),
            "method_count": self.method_count,
            "string_count": self.string_count,
            "dex_parse_errors": list(self.dex_parse_errors),
            "app_class_count": self.app_class_count,
            "app_class_samples": list(self.app_class_samples),
            "native_libs": [n.to_dict() for n in self.native_libs],
            "debug_libs": self.debug_libs,
            "prohibited_files": list(self.prohibited_files),
            "secrets": list(self.secrets),
            "secret_count": self.secret_count,
            "http_urls": list(self.http_urls),
            "http_url_count": self.http_url_count,
            "placeholders": list(self.placeholders),
            "placeholder_count": self.placeholder_count,
            "scanned_text_files": self.scanned_text_files,
            "inspection_notes": list(self.inspection_notes),
        })
        return data


# ---------------------------------------------------------------------------
# ELF and ZIP helpers
# ---------------------------------------------------------------------------

def elf_load_alignments(data: bytes) -> tuple[int | None, list[int]]:
    """Return (elf_class, p_align values of PT_LOAD segments). None on unparseable data."""
    if len(data) < 0x40 or data[:4] != b"\x7fELF":
        return None, []
    ei_class = data[4]
    ei_data = data[5]
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        return ei_class, []
    aligns: list[int] = []
    try:
        if ei_class == 2:
            if len(data) < 0x40:
                return ei_class, []
            e_phoff = struct.unpack_from(endian + "Q", data, 0x20)[0]
            e_phentsize = struct.unpack_from(endian + "H", data, 0x36)[0]
            e_phnum = struct.unpack_from(endian + "H", data, 0x38)[0]
            if e_phentsize < 56 or e_phnum > 4096:
                return ei_class, []
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                if off + 56 > len(data):
                    break
                p_type = struct.unpack_from(endian + "I", data, off)[0]
                if p_type == 1:  # PT_LOAD
                    aligns.append(struct.unpack_from(endian + "Q", data, off + 0x30)[0])
        elif ei_class == 1:
            e_phoff = struct.unpack_from(endian + "I", data, 0x1C)[0]
            e_phentsize = struct.unpack_from(endian + "H", data, 0x2A)[0]
            e_phnum = struct.unpack_from(endian + "H", data, 0x2C)[0]
            if e_phentsize < 32 or e_phnum > 4096:
                return ei_class, []
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                if off + 32 > len(data):
                    break
                p_type = struct.unpack_from(endian + "I", data, off)[0]
                if p_type == 1:
                    aligns.append(struct.unpack_from(endian + "I", data, off + 28)[0])
        else:
            return ei_class, []
    except struct.error:
        return ei_class, aligns
    return ei_class, aligns


def _zip_data_offset(fh, info: zipfile.ZipInfo) -> int | None:
    """Compute the file offset of an entry's data via the local file header."""
    try:
        fh.seek(info.header_offset)
        header = fh.read(30)
        if len(header) < 30:
            return None
        sig, _ver, _flag, _comp, _mt, _md, _crc, _cs, _us, name_len, extra_len = struct.unpack("<IHHHHHIIIHH", header)
        if sig != 0x04034B50:
            return None
        return info.header_offset + 30 + name_len + extra_len
    except (OSError, struct.error):
        return None


def _is_probably_text(head: bytes) -> bool:
    if not head:
        return False
    if b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
        return True
    except UnicodeDecodeError:
        # Allow a partial multibyte sequence at the end of the peek window.
        try:
            head[:-4].decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False


# ---------------------------------------------------------------------------
# String scanning
# ---------------------------------------------------------------------------

_BUILTIN_SECRET_PREFIXES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("AKIA", "ASIA"), "aws_access_key_id"),
    (("AIza",), "google_api_key"),
    (("sk_live_",), "stripe_live_secret_key"),
    (("xox",), "slack_token"),
    (("ghp_", "gho_", "ghu_", "ghs_", "ghr_"), "github_token"),
    (("GOCSPX-",), "google_oauth_client_secret"),
    (("-----BEGIN",), "private_key_block"),
)


class _ScanState:
    """Fast literal-prefilter + bulk string scanning over DEX/resource/asset blobs."""

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self.secret_patterns: list[tuple[str, re.Pattern[str]]] = list(BUILTIN_SECRET_PATTERNS)
        self.builtin_map: dict[str, re.Pattern[str]] = dict(BUILTIN_SECRET_PATTERNS)
        self.extra_secret_patterns: list[tuple[str, re.Pattern[str]]] = []
        for idx, pattern in enumerate(config.extra_secret_patterns):
            try:
                self.extra_secret_patterns.append((f"extra_{idx + 1}", re.compile(pattern)))
            except re.error:
                continue
        self.placeholder_patterns: list[str] = [p for p in config.placeholder_patterns if p]
        self.secret_keys: set[tuple[str, str]] = set()
        self.url_keys: set[str] = set()
        self.placeholder_keys: set[tuple[str, str]] = set()
        self.secrets: list[dict[str, Any]] = []
        self.http_urls: list[dict[str, Any]] = []
        self.placeholders: list[dict[str, Any]] = []
        self.secret_count = 0
        self.http_url_count = 0
        self.placeholder_count = 0
        self.allowlist = [p.lower() for p in config.http_url_allowlist]
        self._placeholder_limit = 49

        # Literal-prefix prefilter for built-in high-confidence secret regexes: the engine
        # only runs each regex at candidate positions, avoiding full regex scans of multi-MB blobs.
        self._prefix_to_name: dict[str, str] = {}
        literals: set[str] = set()
        for prefixes, name in _BUILTIN_SECRET_PREFIXES:
            for literal in prefixes:
                self._prefix_to_name[literal] = name
                literals.add(literal)
        self._secret_prefilter: re.Pattern[str] | None = None
        if literals:
            self._secret_prefilter = re.compile("|".join(re.escape(lit) for lit in sorted(literals, key=len, reverse=True)))

    @staticmethod
    def redact(value: str) -> str:
        if len(value) <= 8:
            return value[:2] + "***"
        return f"{value[:4]}…{value[-2:]} (len={len(value)})"

    def _record_secret(self, name: str, raw: str, source: str) -> None:
        key = (name, raw)
        if key in self.secret_keys:
            return
        self.secret_keys.add(key)
        self.secret_count += 1
        if len(self.secrets) < 25:
            self.secrets.append({"pattern": name, "value": self.redact(raw), "source": source})

    @staticmethod
    def _is_word_char(ch: str) -> bool:
        return ch == "_" or (ch.isascii() and ch.isalnum())

    def scan(self, blob: str, source: str) -> None:
        if not blob:
            return
        # --- Secrets: built-in patterns via literal prefix prefilter, then custom regexes.
        if self._secret_prefilter is not None:
            for match in self._secret_prefilter.finditer(blob):
                name = self._prefix_to_name.get(match.group(0))
                if name is None:
                    continue
                regex = self.builtin_map.get(name)
                if regex is None:
                    continue
                full = regex.match(blob, match.start())
                if full is not None:
                    self._record_secret(name, full.group(0), source)
        for name, regex in self.extra_secret_patterns:
            for match in regex.finditer(blob):
                self._record_secret(name, match.group(0), source)

        # --- Cleartext http:// URLs.
        for match in HTTP_URL_RE.finditer(blob):
            url = match.group(0).rstrip(".,;:!?)\\]}")
            if not url or len(url) > 2048:
                continue
            low_url = url.lower()
            if any(low_url.startswith(prefix) for prefix in self.allowlist):
                continue
            host = low_url[len("http://"):].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            if host.startswith("["):
                hostname = host.split("]", 1)[0] + "]"
            elif ":" in host:
                hostname = host.split(":", 1)[0]
            else:
                hostname = host
            if hostname in LOCAL_HOSTS:
                continue
            if url in self.url_keys:
                continue
            self.url_keys.add(url)
            self.http_url_count += 1
            if len(self.http_urls) < 40:
                self.http_urls.append({"url": url, "source": source})

        # --- Placeholder/dev patterns: case-insensitive literal search with identifier boundaries
        #     (so "LocalHostDefaultProvider" does not match "localhost", but "localhost:8080" does).
        if self.placeholder_patterns:
            low = blob.lower()
            for pattern in self.placeholder_patterns:
                key = (pattern, source)
                if key in self.placeholder_keys:
                    continue
                needle = pattern.lower()
                if not needle:
                    continue
                count = 0
                start = 0
                while True:
                    pos = low.find(needle, start)
                    if pos < 0:
                        break
                    before = low[pos - 1] if pos > 0 else ""
                    after_idx = pos + len(needle)
                    after = low[after_idx] if after_idx < len(low) else ""
                    if not self._is_word_char(before) and not self._is_word_char(after):
                        count += 1
                        if count >= self._placeholder_limit:
                            break
                        start = pos + len(needle)
                    else:
                        start = pos + 1
                if count:
                    self.placeholder_keys.add(key)
                    self.placeholder_count += count
                    if len(self.placeholders) < 60:
                        self.placeholders.append({"pattern": pattern, "source": source, "occurrences": count})


# ---------------------------------------------------------------------------
# Artifact inspection
# ---------------------------------------------------------------------------

def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _detect_type(names: set[str]) -> str | None:
    if "BundleConfig.pb" in names or "base/manifest/AndroidManifest.xml" in names:
        return "aab"
    if "AndroidManifest.xml" in names:
        return "apk"
    return None


def _detect_framework(names: set[str]) -> str:
    lower = [n.lower() for n in names]
    if any("flutter_assets/" in n for n in lower) or any(n.endswith("/libflutter.so") or n == "libflutter.so" for n in lower):
        return "flutter"
    if any(n.endswith(("libhermes.so", "libreactnativejni.so", "libhermestooling.so")) for n in lower) \
            or any(n.endswith("assets/index.android.bundle") for n in lower):
        return "react-native"
    if any(n.endswith("assets/capacitor.config.json") or n.endswith("/libcapacitor.so") or n.endswith("libcapacitorandroid.so") for n in lower):
        return "capacitor"
    if any(n.endswith("assets/www/cordova.js") or n.endswith("assets/www/cordova_plugins.js") for n in lower):
        return "cordova"
    if any(n.endswith("/libunity.so") for n in lower):
        return "unity"
    return "native-android"


def _scan_text_entries(zf: zipfile.ZipFile, names: list[str], state: _ScanState,
                       scan_cfg: ScanConfig, notes: list[str]) -> int:
    scanned = 0
    props = {
        ".json", ".txt", ".xml", ".js", ".mjs", ".cjs", ".html", ".htm", ".css", ".properties",
        ".yaml", ".yml", ".csv", ".md", ".cfg", ".conf", ".ini", ".env", ".tsv", ".graphql", ".jsx",
        ".ts", ".vue", ".mustache", ".hbs", ".ftl", ".tmpl",
    }
    for name in names:
        lower = name.lower()
        if lower.endswith("/") or lower.startswith("meta-inf/") or "/meta-inf/" in lower:
            continue
        if lower.endswith(".dex") or lower.endswith(".so") or lower.endswith("resources.arsc") \
                or lower.endswith("/resources.pb") or lower == "resources.pb":
            continue
        if lower.endswith("androidmanifest.xml"):
            continue
        basename = lower.rsplit("/", 1)[-1]
        ext = "." + basename.rsplit(".", 1)[-1] if "." in basename else ""
        if ext in BINARY_EXTENSIONS:
            continue
        try:
            info = zf.getinfo(name)
            if info.file_size == 0 or info.file_size > MAX_TEXT_SCAN_BYTES:
                continue
            data = zf.read(name)
        except (KeyError, zipfile.BadZipFile, OSError, RuntimeError):
            continue
        if len(data) < 8:
            continue
        if data[:4] == b"\x03\x00\x08\x00":  # compiled binary XML in assets/res
            continue
        if ext not in props:
            # Unknown extension: only scan if it looks like text and is reasonably sized.
            if info.file_size > 512 * 1024 or not _is_probably_text(data[:512]):
                continue
        elif not _is_probably_text(data[:512]):
            continue
        text = data.decode("utf-8", errors="ignore")
        state.scan(text, name)
        scanned += 1
    _ = scan_cfg
    _ = notes
    return scanned


def inspect_artifact(path: str | Path, scan_config: ScanConfig | None = None) -> ArtifactInfo:
    """Inspect an APK or AAB. Raises ArtifactError for missing/unreadable/unsupported files."""
    scan_config = scan_config or ScanConfig()
    p = Path(path)
    if not p.exists():
        raise ArtifactError(f"Artifact not found: {p}")
    if not p.is_file():
        raise ArtifactError(f"Artifact is not a file: {p}")
    try:
        size_bytes = p.stat().st_size
    except OSError as exc:
        raise ArtifactError(f"Cannot stat artifact {p}: {exc}") from exc
    if size_bytes == 0:
        raise ArtifactError(f"Artifact is empty: {p}")
    try:
        digest = sha256_file(p)
    except OSError as exc:
        raise ArtifactError(f"Cannot read artifact {p}: {exc}") from exc
    try:
        zf = zipfile.ZipFile(p)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArtifactError(f"Artifact is not a readable ZIP/APK/AAB archive: {exc}") from exc

    with zf:
        try:
            infos = zf.infolist()
            names = [i.filename for i in infos]
        except (zipfile.BadZipFile, OSError) as exc:
            raise ArtifactError(f"Cannot list archive entries: {exc}") from exc
        names_set = set(names)
        art_type = _detect_type(names_set)
        if art_type is None:
            raise ArtifactError(
                "Unsupported archive: expected an APK (AndroidManifest.xml at archive root) "
                "or an AAB (BundleConfig.pb / base/manifest/AndroidManifest.xml)"
            )

        notes: list[str] = []
        manifest: XmlElement
        manifest_source: str
        if art_type == "apk":
            try:
                manifest_bytes = zf.read("AndroidManifest.xml")
            except (KeyError, zipfile.BadZipFile, OSError) as exc:
                raise ArtifactError(f"Cannot read AndroidManifest.xml: {exc}") from exc
            try:
                manifest = parse_axml(manifest_bytes)
                manifest_source = "axml"
            except (AxmlError, struct.error, IndexError, ValueError) as exc:
                raise ArtifactError(f"Cannot decode binary AndroidManifest.xml: {exc}") from exc
        else:
            try:
                manifest_bytes = zf.read("base/manifest/AndroidManifest.xml")
            except (KeyError, zipfile.BadZipFile, OSError) as exc:
                raise ArtifactError(f"Cannot read base/manifest/AndroidManifest.xml: {exc}") from exc
            try:
                manifest = parse_proto_xml(manifest_bytes)
                manifest_source = "protoxml"
            except (ProtoXmlError, ValueError, struct.error) as exc:
                raise ArtifactError(f"Cannot decode protobuf AAB manifest: {exc}") from exc

        app_id = get_app_id(manifest)
        sdk = get_sdk_info(manifest)
        artifact = ArtifactInfo(
            path=str(p),
            type=art_type,
            size_bytes=size_bytes,
            sha256=digest,
            entries_count=len(names),
            manifest=manifest,
            manifest_source=manifest_source,
            signing=SigningInfo(),
            app_id=app_id,
            version_code=get_version_code(manifest),
            version_code_raw=get_version_code_raw(manifest),
            version_name=get_version_name(manifest),
            min_sdk=sdk["min_sdk"],
            target_sdk=sdk["target_sdk"],
            min_sdk_raw=sdk["min_raw"],
            target_sdk_raw=sdk["target_raw"],
            compile_sdk=get_compile_sdk(manifest),
            framework=_detect_framework(names_set),
            is_flutter=_detect_framework(names_set) == "flutter",
        )

        # Modules / feature modules (AAB layout: <module>/manifest/AndroidManifest.xml)
        if art_type == "aab":
            modules: list[str] = []
            feature_modules: list[str] = []
            for n in names:
                parts = n.split("/")
                if len(parts) >= 2 and parts[1] in ("manifest", "dex", "lib", "assets", "res", "root"):
                    if parts[0] not in modules:
                        modules.append(parts[0])
                if len(parts) >= 3 and parts[1] == "manifest" and parts[2] == "AndroidManifest.xml":
                    if parts[0] not in modules:
                        modules.append(parts[0])
                    if parts[0] != "base" and parts[0] not in feature_modules:
                        feature_modules.append(parts[0])
            artifact.modules = modules
            artifact.feature_modules = feature_modules

        # Baseline profile detection (APK assets/dexopt; AAB metadata or module dexopt)
        bp_entries = []
        for n in names:
            low = n.lower()
            if low.endswith(("assets/dexopt/baseline.prof", "assets/dexopt/baseline.profm")) \
                    or low.endswith(("bundle-metadata/com.android.tools.build.profiles/baseline.prof",
                                     "bundle-metadata/com.android.tools.build.profiles/baseline.profm")):
                bp_entries.append(n)
            elif re.search(r"/dexopt/baseline\.prof[m]?$", low):
                bp_entries.append(n)
        artifact.baseline_profile_packaged = bool(bp_entries)
        artifact.baseline_profile_entries = bp_entries

        # Flutter debug/JIT kernel blob
        if artifact.is_flutter:
            artifact.flutter_debug_kernel_blob = any(
                n.lower().endswith("flutter_assets/kernel_blob.bin") for n in names
            )

        # Prohibited files
        artifact.prohibited_files = sorted({n for n in names if PROHIBITED_BASENAME_RE.search(n)})

        # Native libraries (+ 16 KB alignment)
        lib_pattern_apk = re.compile(r"^lib/([^/]+)/([^/]+\.so)$")
        lib_pattern_aab = re.compile(r"^([^/]+)/lib/([^/]+)/([^/]+\.so)$")
        fh = open(p, "rb")
        try:
            for info in infos:
                name = info.filename
                m = lib_pattern_apk.match(name) if art_type == "apk" else lib_pattern_aab.match(name)
                if not m:
                    continue
                if art_type == "apk":
                    module, abi, libname = None, m.group(1), m.group(2)
                else:
                    module, abi, libname = m.group(1), m.group(2), m.group(3)
                try:
                    data = zf.read(info)
                except (zipfile.BadZipFile, OSError, RuntimeError):
                    data = b""
                elf_class, aligns = elf_load_alignments(data)
                min_align = min(aligns) if aligns else None
                elf_ok = (min_align >= 16384) if (elf_class is not None and aligns) else None
                stored = info.compress_type == zipfile.ZIP_STORED
                data_off = _zip_data_offset(fh, info) if stored else None
                zip_aligned = ((data_off % 16384) == 0) if (stored and data_off is not None) else None
                zip_ok = zip_aligned if stored else None  # compressed libs are page-aligned after install
                artifact.native_libs.append(NativeLibInfo(
                    module=module, abi=abi, name=libname, entry=name, size=info.file_size,
                    stored=stored, zip_data_offset=data_off, zip_aligned_16k=zip_aligned,
                    elf_class=elf_class, load_aligns=aligns, min_load_align=min_align,
                    elf_ok=elf_ok, zip_ok=zip_ok,
                ))
        finally:
            fh.close()
        artifact.native_libs.sort(key=lambda n: (n.module or "", n.abi, n.name))
        artifact.abis = sorted({n.abi for n in artifact.native_libs})

        # Signing inspection
        try:
            if art_type == "apk":
                artifact.signing = inspect_apk_signature(p, artifact.min_sdk)
            else:
                artifact.signing = inspect_aab_signature(p)
        except Exception as exc:  # defensive: signing inspection must not crash the gate
            artifact.signing = SigningInfo(notes=[f"Signing inspection failed unexpectedly: {exc}"])
            artifact.inspection_notes.append(f"Signing inspection failed unexpectedly: {exc}")

        # DEX parsing + class inventory
        dex_entries: list[zipfile.ZipInfo] = []
        for info in infos:
            n = info.filename
            if art_type == "apk":
                if re.fullmatch(r"classes\d*\.dex", n):
                    dex_entries.append(info)
            else:
                if re.fullmatch(r"[^/]+/dex/classes\d*\.dex", n):
                    dex_entries.append(info)
        dex_entries.sort(key=lambda i: i.filename)
        dex_results: list[DexFile] = []
        for info in dex_entries:
            artifact.dex_uncompressed_bytes += info.file_size
            try:
                data = zf.read(info)
                dex = parse_dex(data, info.filename)
                dex_results.append(dex)
                artifact.dex_files.append(info.filename)
                artifact.dex_versions.append(dex.version)
                artifact.class_count += len(dex.class_names)
                artifact.method_count += dex.method_count
                artifact.string_count += len(dex.strings)
            except (DexError, zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
                artifact.dex_parse_errors.append(str(exc))

        # Inventory of trackers / debug libs / compose / app classes
        class_names: list[str] = []
        for dex in dex_results:
            class_names.extend(dex.class_names)
        tracker_prefixes: list[tuple[str, str]] = []
        for t in TRACKERS:
            for prefix in t.class_prefixes:
                tracker_prefixes.append((prefix, t.key))
        debug_prefixes: list[tuple[str, str]] = []
        for lib_name, prefixes in DEBUG_LIB_PREFIXES:
            for prefix in prefixes:
                debug_prefixes.append((prefix, lib_name))
        app_prefix = f"L{app_id.replace('.', '/')}/" if app_id else None
        tracker_samples: dict[str, list[str]] = {}
        debug_samples: dict[str, list[str]] = {}
        for cls in class_names:
            if cls.startswith("Landroidx/compose/"):
                artifact.compose = True
            for prefix, key in tracker_prefixes:
                if cls.startswith(prefix):
                    samples = tracker_samples.setdefault(key, [])
                    if len(samples) < 3 and cls not in samples:
                        samples.append(cls)
            for prefix, lib_name in debug_prefixes:
                if cls.startswith(prefix):
                    samples = debug_samples.setdefault(lib_name, [])
                    if len(samples) < 3 and cls not in samples:
                        samples.append(cls)
            if app_prefix and cls.startswith(app_prefix):
                artifact.app_class_count += 1
                if len(artifact.app_class_samples) < 8 and cls not in artifact.app_class_samples:
                    artifact.app_class_samples.append(cls)
        from .trackers import TRACKERS_BY_KEY
        for key in sorted(tracker_samples):
            t = TRACKERS_BY_KEY[key]
            artifact.trackers[key] = {
                "name": t.name, "category": t.category, "evidence": tracker_samples[key],
            }
        for lib_name in sorted(debug_samples):
            artifact.debug_libs[lib_name] = {"evidence": debug_samples[lib_name]}

        # String scans over manifest values, DEX pools, text assets and resources
        state = _ScanState(scan_config)
        manifest_blob = collect_string_values(manifest)
        state.scan(manifest_blob, "AndroidManifest.xml")
        for dex in dex_results:
            state.scan("\n".join(dex.strings), dex.label)
        scanned_text = _scan_text_entries(zf, names, state, scan_config, notes)
        # Binary resource tables: scan both UTF-8/latin-1 and UTF-16LE decodings.
        for info in infos:
            low = info.filename.lower()
            if low.endswith("resources.arsc") or low == "resources.pb" or low.endswith("/resources.pb"):
                if info.file_size > MAX_RESOURCE_SCAN_BYTES:
                    notes.append(f"Skipped large resource table {info.filename} ({info.file_size} bytes) during string scan")
                    continue
                try:
                    data = zf.read(info)
                except (zipfile.BadZipFile, OSError, RuntimeError):
                    continue
                state.scan(data.decode("latin-1"), info.filename)
                # AAB resources.pb stores protobuf string fields (UTF-8); resources.arsc
                # string pools may be UTF-16LE, so scan that decoding as well for APKs.
                if len(data) % 2 == 0 and not low.endswith("resources.pb"):
                    state.scan(data.decode("utf-16-le", errors="ignore"), info.filename)
        artifact.scanned_text_files = scanned_text
        artifact.secrets = state.secrets
        artifact.secret_count = state.secret_count
        artifact.http_urls = state.http_urls
        artifact.http_url_count = state.http_url_count
        artifact.placeholders = state.placeholders
        artifact.placeholder_count = state.placeholder_count

        if artifact.dex_parse_errors:
            notes.append(f"{len(artifact.dex_parse_errors)} DEX file(s) could not be parsed: {artifact.dex_parse_errors[0]}")
        artifact.inspection_notes.extend(notes)
        artifact.inspection_notes.extend(artifact.signing.notes)
        _ = names_set
        return artifact
