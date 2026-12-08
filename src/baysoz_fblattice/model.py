"""Core data model for parsed Fluent Bit configuration and findings.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

__all__ = ["Config", "Entry", "Finding", "Section", "Severity"]


class Severity(str, Enum):
    """Normalised finding severity shared across every output format."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Return an ordering rank where larger means more severe."""
        return {"error": 3, "warning": 2, "info": 1}[self.value]

    @property
    def sarif_level(self) -> str:
        """Map this severity onto a SARIF result level."""
        return {"error": "error", "warning": "warning", "info": "note"}[self.value]


@dataclass(frozen=True, slots=True)
class Finding:
    """A single deterministic finding emitted by the engine."""

    rule_id: str
    severity: Severity
    category: str
    title: str
    message: str
    file: str
    line: int
    hint: str = ""

    def sort_key(self) -> tuple[str, int, str, str]:
        """Stable sort key so every report is byte-for-byte reproducible."""
        return (self.file, self.line, self.rule_id, self.message)


@dataclass(frozen=True, slots=True)
class Entry:
    """A single ``Key Value`` pair inside a configuration section."""

    key: str
    value: str
    line: int
    raw_key: str


@dataclass(slots=True)
class Section:
    """A ``[SECTION]`` block with its ordered key/value entries."""

    kind: str
    line: int
    file: str
    entries: list[Entry] = field(default_factory=list)

    def get_all(self, key: str) -> list[str]:
        """Return every value for ``key`` (case-insensitive), in order."""
        wanted = key.lower()
        return [entry.value for entry in self.entries if entry.key.lower() == wanted]

    def get(self, key: str) -> str | None:
        """Return the last value for ``key`` (case-insensitive), or ``None``."""
        values = self.get_all(key)
        return values[-1] if values else None

    def entry(self, key: str) -> Entry | None:
        """Return the last entry matching ``key`` (case-insensitive)."""
        wanted = key.lower()
        found: Entry | None = None
        for item in self.entries:
            if item.key.lower() == wanted:
                found = item
        return found

    def has(self, key: str) -> bool:
        """Return whether ``key`` exists at least once."""
        return self.entry(key) is not None

    def plugin(self) -> str:
        """Return the lower-case plugin name declared by this section."""
        value = self.get("name")
        return value.strip().lower() if value else ""

    def duplicate_keys(self) -> list[Entry]:
        """Return entries whose key already appeared earlier in the section."""
        seen: set[str] = set()
        duplicates: list[Entry] = []
        for item in self.entries:
            lowered = item.key.lower()
            if lowered in seen:
                duplicates.append(item)
            else:
                seen.add(lowered)
        return duplicates


@dataclass(slots=True)
class Config:
    """A fully parsed logical configuration (root file plus includes)."""

    sections: list[Section] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    parse_findings: list[Finding] = field(default_factory=list)

    def by_kind(self, kind: str) -> list[Section]:
        """Return every section whose kind matches ``kind`` (case-insensitive)."""
        wanted = kind.upper()
        return [section for section in self.sections if section.kind.upper() == wanted]

    def has_pipeline(self) -> bool:
        """Return ``True`` when the config declares a real log pipeline."""
        pipeline = {"SERVICE", "INPUT", "FILTER", "OUTPUT"}
        return any(section.kind.upper() in pipeline for section in self.sections)
