"""Pure-Python decoder for protobuf-encoded AndroidManifest.xml inside AAB files.

Android App Bundles store module manifests as aapt2 ``XmlNode`` protobuf
messages. This module implements just enough protobuf wire decoding (varints
and length-delimited fields) to reconstruct the shared ``XmlElement`` tree
without bundletool or a JVM.
"""

from __future__ import annotations

from typing import Any, Iterator

from .xmlmodel import NS_PREFIX, XmlAttr, XmlElement


class ProtoXmlError(ValueError):
    pass


def _read_varint(data: bytes, pos: int, end: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < end and shift < 70:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    raise ProtoXmlError("Truncated or overlong varint in protobuf data")


def iter_fields(data: bytes) -> Iterator[tuple[int, int, Any]]:
    """Yield (field_number, wire_type, value) for a protobuf message.

    Wire type 0 -> int, 1/5 -> raw bytes, 2 -> bytes slice, 3/4 -> unsupported.
    """
    pos, end = 0, len(data)
    while pos < end:
        key, pos = _read_varint(data, pos, end)
        field_no, wire = key >> 3, key & 7
        if wire == 0:
            value, pos = _read_varint(data, pos, end)
        elif wire == 1:
            if pos + 8 > end:
                raise ProtoXmlError("Truncated fixed64 field")
            value = data[pos:pos + 8]
            pos += 8
        elif wire == 2:
            length, pos = _read_varint(data, pos, end)
            if pos + length > end:
                raise ProtoXmlError("Length-delimited field exceeds message bounds")
            value = data[pos:pos + length]
            pos += length
        elif wire == 5:
            if pos + 4 > end:
                raise ProtoXmlError("Truncated fixed32 field")
            value = data[pos:pos + 4]
            pos += 4
        else:
            raise ProtoXmlError(f"Unsupported protobuf wire type {wire}")
        yield field_no, wire, value


def _as_text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _decode_primitive(data: bytes) -> Any:
    """Best-effort decode of aapt2 Primitive message (used only when value is absent)."""
    values: list[tuple[int, int]] = []
    for f, w, v in iter_fields(data):
        if w == 0:
            values.append((f, v))
        elif w == 5 and f == 3:  # float_value
            import struct
            return struct.unpack("<f", v)[0]
        elif w == 1 and f == 4:  # double_value
            import struct
            return struct.unpack("<d", v)[0]
    if not values:
        return None
    f, v = values[0]
    if f == 7:
        return bool(v)
    if f in (5, 6):
        return v
    return v


def _decode_compiled_item(data: bytes) -> Any:
    """Best-effort decode of aapt2 Item message when XmlAttribute.value is empty."""
    for f, w, v in iter_fields(data):
        if w == 2 and f == 2:  # str -> String { value = 1, source = 2 }
            for sf, sw, sv in iter_fields(v):
                if sf == 1 and sw == 2:
                    return _as_text(sv)
        if w == 2 and f == 3:  # raw_str -> String
            for sf, sw, sv in iter_fields(v):
                if sf == 1 and sw == 2:
                    return _as_text(sv)
        if w == 2 and f == 7:  # primitive
            return _decode_primitive(v)
        if w == 0 and f == 1:  # ref
            return f"@0x{v:08x}"
    return None


def _decode_attribute(data: bytes, ns_prefix: dict[str, str]) -> XmlAttr:
    ns_uri = ""
    name = ""
    value: Any = None
    resource_id: int | None = None
    compiled_item: bytes | None = None
    for f, w, v in iter_fields(data):
        if f == 1 and w == 2:
            ns_uri = _as_text(v)
        elif f == 2 and w == 2:
            name = _as_text(v)
        elif f == 3 and w == 2:
            value = _as_text(v)
        elif f == 5 and w == 0:
            resource_id = v
        elif f == 6 and w == 2:
            compiled_item = bytes(v)
    if value is None and compiled_item is not None:
        value = _decode_compiled_item(compiled_item)
    if value is None:
        value = ""
    prefix = ns_prefix.get(ns_uri) or NS_PREFIX.get(ns_uri, "")
    return XmlAttr(name=name, namespace=ns_uri, value=value, raw=None, prefix=prefix)


def _decode_element(data: bytes, ns_prefix: dict[str, str], parent: XmlElement | None = None) -> XmlElement:
    tag = ""
    ns_uri = ""
    attrs: list[XmlAttr] = []
    child_nodes: list[bytes] = []
    local_prefixes = dict(ns_prefix)
    decls: list[tuple[str, str]] = []
    attributes: list[bytes] = []

    for f, w, v in iter_fields(data):
        if f == 1 and w == 2:  # namespace_declaration
            prefix = ""
            uri = ""
            for nf, nw, nv in iter_fields(v):
                if nf == 1 and nw == 2:
                    prefix = _as_text(nv)
                elif nf == 2 and nw == 2:
                    uri = _as_text(nv)
            if prefix and uri:
                decls.append((prefix, uri))
        elif f == 2 and w == 2:
            ns_uri = _as_text(v)
        elif f == 3 and w == 2:
            tag = _as_text(v)
        elif f == 4 and w == 2:
            attributes.append(bytes(v))
        elif f == 5 and w == 2:
            child_nodes.append(bytes(v))
    for prefix, uri in decls:
        local_prefixes[uri] = prefix
    for raw_attr in attributes:
        attrs.append(_decode_attribute(raw_attr, local_prefixes))
    el = XmlElement(tag=tag, attrs=attrs, parent=parent)
    _ = ns_uri
    for raw_child in child_nodes:
        text_parts = _decode_node_into(raw_child, local_prefixes, el)
        if text_parts:
            el.text += text_parts
    return el


def _decode_node_into(data: bytes, ns_prefix: dict[str, str], parent: XmlElement) -> str:
    text = ""
    for f, w, v in iter_fields(data):
        if f == 1 and w == 2:  # element
            child_el = _decode_element(v, ns_prefix, parent=parent)
            parent.children.append(child_el)
        elif f == 2 and w == 2:  # text
            text += _as_text(v)
    return text


def parse_proto_xml(data: bytes) -> XmlElement:
    """Decode an aapt2 proto XML document (typically an AAB module manifest)."""
    root_el: XmlElement | None = None
    for f, w, v in iter_fields(data):
        if f == 1 and w == 2:
            if root_el is None:
                root_el = _decode_element(v, dict(NS_PREFIX))
            else:
                # Multiple top-level elements are unexpected; ignore extras.
                pass
        elif f == 2 and w == 2:
            pass  # top-level text
        elif f == 3 and w == 2:
            pass  # Source position
    if root_el is None or not root_el.tag:
        raise ProtoXmlError("No root XML element found in protobuf manifest")
    return root_el
