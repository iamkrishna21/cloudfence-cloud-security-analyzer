from dataclasses import dataclass, field
from typing import Any


@dataclass
class Resource:
    kind: str
    name: str
    props: dict
    path: str
    line: int | None
    dialect: str
    property_lines: dict = field(default_factory=dict)

    @property
    def address(self):
        return f"{self.kind}.{self.name}"


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    title: str
    severity: str
    description: str
    impact: str
    remediation: str
    principle: str
    example: str
    confidence: str = "high"


@dataclass
class Parsed:
    resources: list[Resource] = field(default_factory=list)
    data: Any = None
    infrastructure: bool = False
    diagnostics: list[str] = field(default_factory=list)
