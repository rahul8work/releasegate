"""Shared XML element model used for binary APK manifests, AAB proto manifests and source manifests."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterator

ANDROID_NS = "http://schemas.android.com/apk/res/android"
TOOLS_NS = "http://schemas.android.com/tools"
RES_AUTO_NS = "http://schemas.android.com/apk/res-auto"
DIST_NS = "http://schemas.android.com/apk/distribution"

NS_PREFIX = {
    ANDROID_NS: "android",
    TOOLS_NS: "tools",
    RES_AUTO_NS: "app",
    DIST_NS: "dist",
}


@dataclass
class XmlAttr:
    name: str
    namespace: str
    value: Any
    raw: Any = None
    prefix: str = ""

    @property
    def qname(self) -> str:
        p = self.prefix or NS_PREFIX.get(self.namespace, "")
        return f"{p}:{self.name}" if p else self.name

    @property
    def local_name(self) -> str:
        return self.name


@dataclass
class XmlElement:
    tag: str
    attrs: list[XmlAttr] = field(default_factory=list)
    children: list["XmlElement"] = field(default_factory=list)
    text: str = ""
    parent: "XmlElement | None" = None
    line: int | None = None

    # -- attributes -----------------------------------------------------------
    def attr(self, name: str, namespace: str | None = ANDROID_NS) -> XmlAttr | None:
        for a in self.attrs:
            if a.name == name and (namespace is None or a.namespace == namespace):
                return a
        return None

    def get(self, name: str, namespace: str | None = ANDROID_NS, default: Any = None) -> Any:
        a = self.attr(name, namespace)
        return a.value if a is not None else default

    def has(self, name: str, namespace: str | None = ANDROID_NS) -> bool:
        return self.attr(name, namespace) is not None

    # -- children -------------------------------------------------------------
    def child(self, tag: str) -> "XmlElement | None":
        for c in self.children:
            if c.tag == tag:
                return c
        return None

    def children_named(self, tag: str) -> list["XmlElement"]:
        return [c for c in self.children if c.tag == tag]

    def iter(self) -> Iterator["XmlElement"]:
        yield self
        for c in self.children:
            yield from c.iter()

    def iter_tag(self, tag: str) -> Iterator["XmlElement"]:
        for el in self.iter():
            if el.tag == tag:
                yield el


def to_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        v = value.strip().lower()
        if v == "true":
            return True
        if v == "false":
            return False
    return None


def to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        v = value.strip()
        if v.lower().startswith("0x"):
            try:
                return int(v, 16)
            except ValueError:
                return None
        try:
            return int(v, 10)
        except ValueError:
            return None
    return None


def format_android_attr(name: str, value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)
