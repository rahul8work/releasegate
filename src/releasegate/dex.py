"""Minimal DEX parser: string pools, class descriptors and method counts."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field


class DexError(ValueError):
    pass


@dataclass
class DexFile:
    label: str
    version: str
    string_count: int
    method_count: int
    field_count: int
    class_names: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)


def _decode_mutf8(raw: bytes) -> str:
    if not raw:
        return ""
    # Fast path: plain ASCII (most identifiers and URLs). bytes.isascii() is C-level.
    if raw.isascii():
        return raw.decode("ascii")
    data = raw.replace(b"\xc0\x80", b"\x00")
    try:
        text = data.decode("utf-8", "surrogatepass")
        if any("\ud800" <= ch <= "\udfff" for ch in text):
            # Combine CESU-8 surrogate pairs (encoded as two 3-byte sequences) into code points.
            return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
        return text
    except (UnicodeDecodeError, UnicodeEncodeError):
        return data.decode("utf-8", "replace")


def _read_uleb128(data: bytes, pos: int, end: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < end and shift < 35:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    return result, pos


def parse_dex(data: bytes, label: str = "classes.dex") -> DexFile:
    """Parse DEX string/type/class tables. Raises DexError on malformed input."""
    size = len(data)
    if size < 0x70 or data[:4] != b"dex\n":
        raise DexError(f"{label}: not a DEX file (bad magic or too short)")
    try:
        version = data[4:7].decode("ascii", errors="replace")
        endian_tag = struct.unpack_from("<I", data, 0x28)[0]
        if endian_tag != 0x12345678:
            raise DexError(f"{label}: unsupported or invalid DEX endian tag 0x{endian_tag:08x}")
        file_size, header_size = struct.unpack_from("<II", data, 0x20)
        if header_size < 0x70 or file_size > size:
            raise DexError(f"{label}: invalid DEX header sizes (file_size={file_size}, actual={size})")
        string_ids_size, string_ids_off = struct.unpack_from("<II", data, 0x38)
        type_ids_size, type_ids_off = struct.unpack_from("<II", data, 0x40)
        field_ids_size = struct.unpack_from("<I", data, 0x50)[0]
        method_ids_size = struct.unpack_from("<I", data, 0x58)[0]
        class_defs_size, class_defs_off = struct.unpack_from("<II", data, 0x60)
    except struct.error as exc:
        raise DexError(f"{label}: truncated DEX header: {exc}") from exc

    def _check_table(off: int, count: int, item_size: int, table: str) -> None:
        if count < 0 or off < 0 or off + count * item_size > size:
            raise DexError(f"{label}: {table} table out of bounds (off={off}, count={count})")

    _check_table(string_ids_off, string_ids_size, 4, "string_ids")
    _check_table(type_ids_off, type_ids_size, 4, "type_ids")
    _check_table(class_defs_off, class_defs_size, 32, "class_defs")

    # String pool
    strings: list[str] = []
    if string_ids_size:
        offsets = struct.unpack_from(f"<{string_ids_size}I", data, string_ids_off)
        for off in offsets:
            if off >= size:
                strings.append("")
                continue
            _utf16_len, p = _read_uleb128(data, off, size)
            end = data.find(b"\x00", p, size)
            if end == -1:
                end = size
            strings.append(_decode_mutf8(data[p:end]))
    else:
        offsets = ()

    # Type descriptors -> class descriptors
    type_names: list[str] = []
    if type_ids_size:
        t_offsets = struct.unpack_from(f"<{type_ids_size}I", data, type_ids_off)
        for descriptor_idx in t_offsets:
            if descriptor_idx < len(strings):
                type_names.append(strings[descriptor_idx])
            else:
                type_names.append("")

    class_names: list[str] = []
    if class_defs_size:
        for i in range(class_defs_size):
            class_idx = struct.unpack_from("<I", data, class_defs_off + i * 32)[0]
            if class_idx < len(type_names):
                class_names.append(type_names[class_idx])

    return DexFile(
        label=label,
        version=version,
        string_count=string_ids_size,
        method_count=method_ids_size,
        field_count=field_ids_size,
        class_names=class_names,
        strings=strings,
    )
