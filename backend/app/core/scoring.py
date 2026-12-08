"""
Calcul du score de surface d'attaque (0-100, 100 = rien à signaler).

Même principe que le risk_engine du Toolkit (pénalités pondérées par
sévérité, agrégées par catégorie), avec deux corrections :

1. Une catégorie vérifiée sans finding compte pour 100 (dans le Toolkit elle
   était ignorée, ce qui faisait qu'un seul finding LOW suffisait à définir
   tout le score).
2. Plafonds : un finding CRITICAL ou HIGH empêche d'afficher un score
   rassurant, même si toutes les autres catégories sont parfaites. Pour un
   dirigeant de PME, « 95/100 » avec un RDP ouvert serait trompeur.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.models import Category, Finding, Severity

CATEGORY_WEIGHTS: dict[Category, float] = {
    Category.PORTS: 1.4,
    Category.CMS: 1.3,
    Category.TLS: 1.2,
    Category.EMAIL: 1.1,
    Category.HTTP_HEADERS: 0.8,
    Category.SUBDOMAINS: 0.7,
}

PENALTY_SATURATION = 30

SEVERITY_CAPS: dict[Severity, float] = {
    Severity.CRITICAL: 49.0,
    Severity.HIGH: 74.0,
}


@dataclass
class CategoryScore:
    category: Category
    score: float
    findings_count: int
    worst_severity: Severity | None

    def to_dict(self) -> dict:
        return {
            "category": self.category.name,
            "category_label": self.category.value,
            "score": self.score,
            "findings_count": self.findings_count,
            "worst_severity": self.worst_severity.value if self.worst_severity else None,
        }


@dataclass
class Assessment:
    score: float
    grade: str
    risk_level: str
    category_scores: list[CategoryScore]

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "grade": self.grade,
            "risk_level": self.risk_level,
            "category_scores": [c.to_dict() for c in self.category_scores],
        }


def grade_from_score(score: float) -> str:
    for threshold, grade in ((90, "A"), (80, "B"), (65, "C"), (50, "D"), (35, "E")):
        if score >= threshold:
            return grade
    return "F"


def level_from_score(score: float) -> str:
    if score >= 85:
        return "FAIBLE"
    if score >= 65:
        return "MODÉRÉ"
    if score >= 40:
        return "ÉLEVÉ"
    return "CRITIQUE"


def _category_score(category: Category, findings: list[Finding]) -> CategoryScore:
    if not findings:
        return CategoryScore(category, 100.0, 0, None)
    penalty = min(sum(f.severity.weight for f in findings), PENALTY_SATURATION)
    score = max(0.0, 100.0 - penalty / PENALTY_SATURATION * 100.0)
    worst = max(findings, key=lambda f: f.severity.weight).severity
    return CategoryScore(category, round(score, 1), len(findings), worst)


def assess(findings: list[Finding], categories_checked: set[Category]) -> Assessment:
    grouped: dict[Category, list[Finding]] = {}
    for f in findings:
        grouped.setdefault(f.category, []).append(f)

    checked = set(categories_checked) | set(grouped)
    scores = [_category_score(c, grouped.get(c, [])) for c in Category if c in checked]

    if not scores:
        global_score = 100.0
    else:
        total_w = sum(CATEGORY_WEIGHTS[c.category] for c in scores)
        global_score = sum(c.score * CATEGORY_WEIGHTS[c.category] for c in scores) / total_w

    present = {f.severity for f in findings}
    for sev, cap in SEVERITY_CAPS.items():
        if sev in present:
            global_score = min(global_score, cap)

    global_score = round(global_score, 1)
    return Assessment(
        score=global_score,
        grade=grade_from_score(global_score),
        risk_level=level_from_score(global_score),
        category_scores=sorted(scores, key=lambda c: c.score),
    )
