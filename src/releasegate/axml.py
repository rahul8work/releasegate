"""Pure-Python Android binary XML (AXML) decoder used for APK manifests.

The decoder handles the resource chunk format emitted by aapt2: string pools
(UTF-8 and UTF-16), resource maps, namespace nodes and start/end element nodes
with typed attribute values. It is intentionally dependency-free so the gate
works on any CI runner without the Android SDK.
"""

from __future__ import annotations

import struct
from typing import Any

from .xmlmodel import NS_PREFIX, XmlAttr, XmlElement

RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

UTF8_FLAG = 0x100

# Res_value data types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_DYNAMIC_REFERENCE = 0x07
TYPE_DYNAMIC_ATTRIBUTE = 0x08
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12
TYPE_FIRST_COLOR = 0x1C
TYPE_LAST_COLOR = 0x1F
TYPE_LAST_INT = 0x1F


class AxmlError(ValueError):
    pass


def _decode_string_pool(chunk: bytes, hsize: int) -> list[str]:
    if len(chunk) < 28:
        raise AxmlError("String pool chunk too short")
    string_count, style_count, flags, strings_start, styles_start = struct.unpack_from("<IIIII", chunk, 8)
    is_utf8 = bool(flags & UTF8_FLAG)
    offsets_start = hsize
    if offsets_start + string_count * 4 > len(chunk):
        raise AxmlError("String pool offsets exceed chunk size")
    offsets = struct.unpack_from(f"<{string_count}I", chunk, offsets_start)
    base = strings_start
    strings: list[str] = []
    for off in offsets:
        p = base + off
        if p < 0 or p >= len(chunk):
            strings.append("")
            continue
        if is_utf8:
            # UTF-16 length prefix (1-2 bytes)
            if p >= len(chunk):
                strings.append("")
                continue
            n = chunk[p]
            p += 1
            if n & 0x80:
                if p >= len(chunk):
                    strings.append("")
                    continue
                n = ((n & 0x7F) << 8) | chunk[p]
                p += 1
            # UTF-8 byte length prefix (1-2 bytes)
            if p >= len(chunk):
                strings.append("")
                continue
            blen = chunk[p]
            p += 1
            if blen & 0x80:
                if p >= len(chunk):
                    strings.append("")
                    continue
                blen = ((blen & 0x7F) << 8) | chunk[p]
                p += 1
            raw = chunk[p:p + blen]
            s = raw.decode("utf-8", errors="replace")
            # Modified UTF-8 encodes NUL as C0 80.
            s = s.replace("\xc0\x80", "\x00")
        else:
            if p + 2 > len(chunk):
                strings.append("")
                continue
            n = struct.unpack_from("<H", chunk, p)[0]
            p += 2
            if n & 0x8000:
                if p + 2 > len(chunk):
                    strings.append("")
                    continue
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", chunk, p)[0]
                p += 2
            raw = chunk[p:p + n * 2]
            s = raw.decode("utf-16-le", errors="replace")
        strings.append(s)
    return strings


def _decode_value(data_type: int, data: int, raw_index: int, strings: list[str]) -> Any:
    if data_type == TYPE_STRING:
        return strings[data] if 0 <= data < len(strings) else ""
    if data_type == TYPE_INT_BOOLEAN:
        return data != 0
    if data_type == TYPE_INT_DEC:
        # Interpret as signed 32-bit when the high bit is set.
        return data - 0x100000000 if data & 0x80000000 else data
    if data_type == TYPE_INT_HEX:
        return data
    if data_type == TYPE_REFERENCE or data_type == TYPE_DYNAMIC_REFERENCE:
        return f"@0x{data:08x}"
    if data_type == TYPE_ATTRIBUTE or data_type == TYPE_DYNAMIC_ATTRIBUTE:
        return f"?0x{data:08x}"
    if data_type == TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", data))[0]
    if data_type == TYPE_DIMENSION:
        return f"dimension(0x{data:08x})"
    if data_type == TYPE_FRACTION:
        return f"fraction(0x{data:08x})"
    if TYPE_FIRST_COLOR <= data_type <= TYPE_LAST_COLOR or data_type == 0x1D or data_type == 0x1E:
        return f"#{data:08x}"
    if data_type == TYPE_NULL:
        return None
    # Fall back to raw string pool value when present.
    if 0 <= raw_index < len(strings):
        return strings[raw_index]
    return data


def parse_axml(data: bytes) -> XmlElement:
    """Decode a binary AndroidManifest.xml and return the root element."""
    if len(data) < 8:
        raise AxmlError("Binary XML data too short")
    ctype, hsize, csize = struct.unpack_from("<HHI", data, 0)
    if ctype != RES_XML_TYPE:
        raise AxmlError(f"Unexpected chunk type 0x{ctype:04x}; not binary Android XML")
    limit = min(len(data), csize if csize >= 8 else len(data))
    pos = hsize if hsize >= 8 else 8
    strings: list[str] = []
    res_ids: list[int] = []
    root: XmlElement | None = None
    stack: list[XmlElement] = []
    ns_prefix: dict[str, str] = dict(NS_PREFIX)

    def s(index: int) -> str:
        if index == 0xFFFFFFFF:
            return ""
        if 0 <= index < len(strings):
            return strings[index]
        # Attribute names can fall back to resource map? Not needed for names in string pool.
        return ""

    while pos + 8 <= limit:
        ctype, chsize, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > limit:
            raise AxmlError(f"Malformed chunk 0x{ctype:04x} at offset {pos}")
        if ctype == RES_STRING_POOL_TYPE:
            strings = _decode_string_pool(data[pos:pos + chunk_size], chsize)
        elif ctype == RES_XML_RESOURCE_MAP_TYPE:
            count = (chunk_size - chsize) // 4
            if count > 0:
                res_ids = list(struct.unpack_from(f"<{count}I", data, pos + chsize))
        elif ctype == RES_XML_START_NAMESPACE_TYPE:
            # ResXMLTree_node (16) + prefix(4) + uri(4)
            if chunk_size >= 24:
                prefix_idx, uri_idx = struct.unpack_from("<II", data, pos + chsize)
                uri = s(uri_idx)
                prefix = s(prefix_idx)
                if uri and prefix:
                    ns_prefix[uri] = prefix
        elif ctype == RES_XML_END_NAMESPACE_TYPE:
            pass
        elif ctype == RES_XML_START_ELEMENT_TYPE:
            node_off = pos
            line = struct.unpack_from("<I", data, node_off + 8)[0] if chunk_size >= 16 else None
            ext_off = pos + chsize  # ResXMLTree_attrExt
            if ext_off + 20 > pos + chunk_size:
                raise AxmlError("Truncated start element chunk")
            ns_idx, name_idx, attr_start, attr_size, attr_count, _id_idx, _cls_idx, _style_idx = struct.unpack_from(
                "<IIHHHHHH", data, ext_off
            )
            tag = s(name_idx)
            attrs: list[XmlAttr] = []
            if attr_size < 20:
                attr_size = 20
            attr_base = ext_off + attr_start
            for i in range(attr_count):
                a_off = attr_base + i * attr_size
                if a_off + 20 > pos + chunk_size:
                    break
                a_ns_idx, a_name_idx, raw_idx, _vsize, _res0, dtype, vdata = struct.unpack_from(
                    "<IIIHBBI", data, a_off
                )
                a_ns = s(a_ns_idx)
                a_name = s(a_name_idx)
                raw_val = s(raw_idx) if raw_idx != 0xFFFFFFFF else None
                value = _decode_value(dtype, vdata, raw_idx, strings)
                # Prefer raw string for string types if value missing
                if value is None and raw_val is not None:
                    value = raw_val
                prefix = ns_prefix.get(a_ns, "")
                attrs.append(XmlAttr(name=a_name, namespace=a_ns, value=value, raw=raw_val, prefix=prefix))
            el = XmlElement(tag=tag, attrs=attrs, line=line)
            if stack:
                el.parent = stack[-1]
                stack[-1].children.append(el)
            elif root is None:
                root = el
            stack.append(el)
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()
        elif ctype == RES_XML_CDATA_TYPE:
            if stack and chunk_size >= chsize + 4:
                text_idx = struct.unpack_from("<I", data, pos + chsize)[0]
                stack[-1].text += s(text_idx)
        pos += chunk_size
    if root is None:
        raise AxmlError("No XML root element found in binary XML data")
    return root
