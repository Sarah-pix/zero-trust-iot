"""RFC 5424-style Syslog formatter with UDP and local JSONL fallback."""

from __future__ import annotations

import json
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class SyslogSink:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 514,
        fallback_path: str | Path | None = None,
        app_name: str = "zt-control-plane",
    ) -> None:
        self.host = host
        self.port = port
        self.app_name = app_name
        self.fallback_path = Path(fallback_path) if fallback_path else None

    def format_message(self, severity: int, event: dict[str, Any]) -> str:
        facility = 16  # local0
        pri = facility * 8 + max(0, min(7, severity))
        ts = datetime.now(timezone.utc).isoformat()
        payload = json.dumps(event, separators=(",", ":"), sort_keys=True)
        return f"<{pri}>1 {ts} zero-trust-k3s {self.app_name} - - - {payload}"

    def emit(self, event: dict[str, Any], severity: int = 6) -> bool:
        line = self.format_message(severity, event)
        sent = False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(0.5)
                sock.sendto(line.encode("utf-8"), (self.host, self.port))
            sent = True
        except OSError:
            sent = False

        if self.fallback_path is not None:
            self.fallback_path.parent.mkdir(parents=True, exist_ok=True)
            with self.fallback_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return sent
