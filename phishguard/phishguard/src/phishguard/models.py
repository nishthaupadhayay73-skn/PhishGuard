"""Data models shared by the URL checker, email checker, reports and web API."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

LOW, MEDIUM, HIGH = "Low", "Medium", "High"


def level_for(score: int) -> str:
    """Map a 0-100 score to a level. Thresholds are documented in docs/THREAT_MODEL.md."""
    if score >= 60:
        return HIGH
    if score >= 30:
        return MEDIUM
    return LOW


def defang(text: str) -> str:
    """Make a URL unclickable (hxxp, [.]) so reports cannot be clicked by accident."""
    return text.replace("http", "hxxp").replace(".", "[.]")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    points: int
    explanation: str  # plain-words reason shown to the user
    advice: str  # what the user should do
    evidence: str = ""  # the exact text that triggered the rule (always shown as plain text)

    @property
    def severity(self) -> str:
        if self.points >= 20:
            return HIGH
        if self.points >= 10:
            return MEDIUM
        return LOW

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity
        return data


@dataclass
class Analysis:
    kind: str  # "url" or "email"
    target: str
    findings: list[Finding] = field(default_factory=list)
    links: list[Analysis] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # text_label is set by analyze_email() after scoring the visible body text
    # independently of the rule engine. Empty string means "not computed" (URL scans).
    text_label: str = ""

    @property
    def score(self) -> int:
        return max(0, min(100, sum(f.points for f in self.findings)))

    @property
    def level(self) -> str:
        return level_for(self.score)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "target": self.target,
            "target_defanged": defang(self.target) if self.kind == "url" else self.target,
            "score": self.score,
            "level": self.level,
            "text_label": self.text_label,
            "findings": [f.to_dict() for f in self.findings],
            "links": [link.to_dict() for link in self.links],
            "notes": list(self.notes),
        }
