"""The finding record every check returns, and the control catalogue."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from functools import cache
from importlib import resources
from typing import Any

import yaml

PASS, FAIL, ERROR = "PASS", "FAIL", "ERROR"
SEVERITIES = ("HIGH", "MEDIUM", "LOW")


@cache
def controls() -> dict[str, dict[str, Any]]:
    text = resources.files("csca").joinpath("controls.yaml").read_text()
    return yaml.safe_load(text)["controls"]


@dataclass(frozen=True)
class Finding:
    control_id: str
    resource: str
    status: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)
    checked_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds"))

    def __post_init__(self) -> None:
        if self.control_id not in controls():
            raise ValueError(f"unknown control {self.control_id}")
        if self.status not in (PASS, FAIL, ERROR):
            raise ValueError(f"invalid status {self.status}")

    @property
    def control(self) -> dict[str, Any]:
        return controls()[self.control_id]

    @property
    def severity(self) -> str:
        return self.control["severity"]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.update(
            severity=self.severity,
            title=self.control["title"],
            iso27001=self.control["iso27001"],
            mode=self.control["mode"],
            recommendation=self.control["recommendation"] if self.status != PASS else "",
        )
        return d


def decision(findings: list[Finding]) -> str:
    """fail on any HIGH failure; warn on MEDIUM failures or any check that could not run; else pass.

    An ERROR means the control was not evaluated. That is never a pass.
    """
    failed = [f for f in findings if f.status == FAIL]
    if any(f.severity == "HIGH" for f in failed):
        return "fail"
    if any(f.severity == "MEDIUM" for f in failed) or any(f.status == ERROR for f in findings):
        return "warn"
    return "pass"
