from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            names = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"Unknown severity '{value}'. Choose from: {names}") from None

    @property
    def label(self) -> str:
        return self.name.title()


@dataclass(frozen=True)
class Finding:
    category: str
    title: str
    severity: Severity
    url: str
    description: str
    recommendation: str = ""
    reference: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.label
        return data
