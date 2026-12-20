"""Manifest queries shared by source and packaged-artifact checks."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .xmlmodel import ANDROID_NS, XmlAttr, XmlElement, to_bool, to_int

APPLICATION_COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
PERMISSION_TAGS = ("uses-permission", "uses-permission-sdk-23")


class SourceManifestError(ValueError):
    pass


def parse_source_manifest(path: str | Path) -> XmlElement:
    """Parse a plain-text AndroidManifest.xml into the shared XmlElement model."""
    try:
        tree = ET.parse(str(path))
    except (ET.ParseError, OSError) as exc:
        raise SourceManifestError(f"Cannot parse source manifest {path}: {exc}") from exc
    return _convert_et(tree.getroot())


def _split_tag(tag: str) -> tuple[str, str]:
    if tag.startswith("{"):
        end = tag.find("}")
        if end != -1:
            return tag[1:end], tag[end + 1:]
    return "", tag


def _convert_et(el: ET.Element) -> XmlElement:
    _ns, tag = _split_tag(el.tag)
    attrs = []
    for key, value in el.attrib.items():
        ns, name = _split_tag(key)
        prefix = "android" if ns == ANDROID_NS else ("tools" if ns.endswith("/tools") else "")
        attrs.append(XmlAttr(name=name, namespace=ns, value=value, prefix=prefix))
    node = XmlElement(tag=tag, attrs=attrs, text=(el.text or "").strip())
    for child in list(el):
        converted = _convert_et(child)
        converted.parent = node
        node.children.append(converted)
    return node


def get_app_id(manifest: XmlElement) -> str | None:
    raw = manifest.get("package", namespace="")
    if raw is None:
        return None
    return str(raw).strip() or None


def get_version_code(manifest: XmlElement) -> Any:
    raw = manifest.get("versionCode", ANDROID_NS)
    if raw is None:
        return None
    return to_int(raw)


def get_version_code_raw(manifest: XmlElement) -> Any:
    return manifest.get("versionCode", ANDROID_NS)


def get_version_name(manifest: XmlElement) -> str | None:
    raw = manifest.get("versionName", ANDROID_NS)
    if raw is None:
        return None
    s = str(raw).strip()
    return s or None


def get_compile_sdk(manifest: XmlElement) -> int | None:
    raw = manifest.get("compileSdkVersion", ANDROID_NS)
    return to_int(raw) if raw is not None else None


def get_sdk_info(manifest: XmlElement) -> dict[str, Any]:
    uses = manifest.child("uses-sdk")
    min_raw = uses.get("minSdkVersion", ANDROID_NS) if uses is not None else None
    target_raw = uses.get("targetSdkVersion", ANDROID_NS) if uses is not None else None
    return {
        "min_sdk": to_int(min_raw) if min_raw is not None else None,
        "target_sdk": to_int(target_raw) if target_raw is not None else None,
        "min_raw": min_raw,
        "target_raw": target_raw,
    }


def get_application(manifest: XmlElement) -> XmlElement | None:
    return manifest.child("application")


def get_permissions(manifest: XmlElement) -> list[str]:
    perms: list[str] = []
    for tag in PERMISSION_TAGS:
        for el in manifest.children_named(tag):
            name = el.get("name", ANDROID_NS)
            if isinstance(name, str) and name and name not in perms:
                perms.append(name)
    return perms


def component_has_launcher_intent_filter(component: XmlElement) -> bool:
    for intent_filter in component.children_named("intent-filter"):
        actions = {str(a.get("name", ANDROID_NS) or "") for a in intent_filter.children_named("action")}
        categories = {str(c.get("name", ANDROID_NS) or "") for c in intent_filter.children_named("category")}
        if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in categories:
            return True
    return False


def get_components(manifest: XmlElement) -> list[dict[str, Any]]:
    """Return every application component with exported state, permission, launcher/deep-link info."""
    app = get_application(manifest)
    if app is None:
        return []
    out: list[dict[str, Any]] = []
    for child in app.children:
        if child.tag not in APPLICATION_COMPONENT_TAGS:
            continue
        name = child.get("name", ANDROID_NS) or child.get("targetActivity", ANDROID_NS) or "?"
        intent_filters = child.children_named("intent-filter")
        has_intent_filter = bool(intent_filters)
        exported_val = to_bool(child.get("exported", ANDROID_NS))
        if exported_val is None:
            exported = has_intent_filter and child.tag in ("activity", "activity-alias", "service", "receiver")
        else:
            exported = exported_val
        permission = child.get("permission", ANDROID_NS)
        read_perm = child.get("readPermission", ANDROID_NS)
        write_perm = child.get("writePermission", ANDROID_NS)
        launcher = child.tag in ("activity", "activity-alias") and component_has_launcher_intent_filter(child)
        deeplink_schemes: list[str] = []
        deeplink_hosts: list[str] = []
        for intent_filter in intent_filters:
            filter_hosts = [str(d.get("host", ANDROID_NS)) for d in intent_filter.children_named("data")
                            if d.get("host", ANDROID_NS) is not None]
            for data in intent_filter.children_named("data"):
                scheme = data.get("scheme", ANDROID_NS)
                if isinstance(scheme, str) and scheme:
                    deeplink_schemes.append(scheme.lower())
                    if scheme.lower() == "http":
                        host_val = data.get("host", ANDROID_NS)
                        deeplink_hosts.append(str(host_val) if host_val is not None else (filter_hosts[0] if filter_hosts else ""))
        protected = permission is not None or read_perm is not None or write_perm is not None
        out.append({
            "tag": child.tag,
            "name": str(name),
            "exported": bool(exported),
            "exported_raw": exported_val,
            "permission": str(permission) if permission is not None else None,
            "protected": protected,
            "launcher": launcher,
            "has_intent_filter": has_intent_filter,
            "deeplink_schemes": deeplink_schemes,
            "http_deeplink_hosts": deeplink_hosts,
        })
    return out


def get_unprotected_exported_components(manifest: XmlElement) -> list[dict[str, Any]]:
    return [c for c in get_components(manifest) if c["exported"] and not c["protected"] and not c["launcher"]]


def get_cleartext_http_deeplinks(manifest: XmlElement) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for comp in get_components(manifest):
        if "http" in comp["deeplink_schemes"]:
            out.append({
                "component": comp["name"],
                "tag": comp["tag"],
                "hosts": comp["http_deeplink_hosts"],
            })
    return out


def collect_string_values(manifest: XmlElement) -> str:
    """Join string attribute values and text for secret/URL/placeholder scanning."""
    values: list[str] = []
    for el in manifest.iter():
        for attr in el.attrs:
            val = attr.value
            if isinstance(val, str) and val and not val.startswith(("@", "?")):
                values.append(val)
        if el.text.strip():
            values.append(el.text.strip())
    return "\n".join(values)
