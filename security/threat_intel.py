"""Local and feed-backed threat intelligence indicator store."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class Indicator:
    kind: str  # "ip" | "device" | "hash"
    value: str
    severity: str = "medium"
    source: str = "local-feed"


class ThreatIntelStore:
    def __init__(self, indicators: Iterable[Indicator] | None = None) -> None:
        self._by_key: dict[tuple[str, str], Indicator] = {}
        for item in indicators or ():
            self.add(item)

    def add(self, indicator: Indicator) -> None:
        self._by_key[(indicator.kind, indicator.value)] = indicator

    def load_json_file(self, path: str | Path) -> int:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        count = 0
        for row in data.get("indicators", []):
            self.add(
                Indicator(
                    kind=row["kind"],
                    value=row["value"],
                    severity=row.get("severity", "medium"),
                    source=row.get("source", str(path)),
                )
            )
            count += 1
        return count

    def lookup(self, kind: str, value: str) -> Indicator | None:
        return self._by_key.get((kind, value))
