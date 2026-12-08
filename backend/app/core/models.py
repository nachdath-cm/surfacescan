"""
Modèles de findings partagés par tous les scanners.

Repris du AI Security Toolkit (risk_toolkit/core/models.py), catégories
adaptées à la surface d'attaque externe.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 10,
            Severity.HIGH: 7,
            Severity.MEDIUM: 4,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }[self]

    @property
    def label_fr(self) -> str:
        return {
            Severity.CRITICAL: "Critique",
            Severity.HIGH: "Élevée",
            Severity.MEDIUM: "Moyenne",
            Severity.LOW: "Faible",
            Severity.INFO: "Info",
        }[self]


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class Category(str, Enum):
    SUBDOMAINS = "Sous-domaines exposés"
    PORTS = "Ports et services exposés"
    HTTP_HEADERS = "En-têtes HTTP"
    TLS = "Chiffrement TLS / HTTPS"
    EMAIL = "Sécurité e-mail (SPF/DKIM/DMARC)"
    CMS = "CMS et versions logicielles"


@dataclass
class Finding:
    category: Category
    severity: Severity
    title: str
    description: str
    location: str = ""
    recommendation: str = ""
    reference: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category.name,
            "category_label": self.category.value,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "location": self.location,
            "recommendation": self.recommendation,
            "reference": self.reference,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        return cls(
            category=Category[d["category"]],
            severity=Severity(d["severity"]),
            title=d["title"],
            description=d["description"],
            location=d.get("location", ""),
            recommendation=d.get("recommendation", ""),
            reference=d.get("reference", ""),
        )


@dataclass
class ScanReport:
    """Résultat brut d'un scan : findings + inventaire des actifs."""

    domain: str
    mode: str  # "passive" | "full"
    findings: list[Finding] = field(default_factory=list)
    categories_checked: set[Category] = field(default_factory=set)
    assets: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def add(self, category: Category, findings: list[Finding]) -> None:
        self.categories_checked.add(category)
        self.findings.extend(findings)

    def by_category(self) -> dict[Category, list[Finding]]:
        grouped: dict[Category, list[Finding]] = {}
        for f in self.findings:
            grouped.setdefault(f.category, []).append(f)
        return grouped

    def by_severity_count(self) -> dict[Severity, int]:
        counts = {s: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: SEVERITY_ORDER.index(f.severity))
