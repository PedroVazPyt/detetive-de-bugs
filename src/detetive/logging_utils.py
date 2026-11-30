"""Log estruturado em JSON Lines (um evento por linha), sempre com redação de segredos."""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

from .security import redact


class JsonlLogger:
    def __init__(self, path: str | Path | None, run_id: str | None = None, echo: bool = False):
        self.path = Path(path) if path else None
        self.run_id = run_id or uuid.uuid4().hex[:8]
        self.echo = echo
        self.seq = 0
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: str, **data) -> dict:
        self.seq += 1
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "run_id": self.run_id,
               "seq": self.seq, "event": event, **data}
        line, _ = redact(json.dumps(rec, ensure_ascii=False, default=str))
        if self.path:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        if self.echo:
            print(f"[{self.seq:02d}] {event}: " + _short(data))
        return json.loads(line)


def _short(d: dict, n: int = 110) -> str:
    s = json.dumps(d, ensure_ascii=False, default=str)
    return s if len(s) <= n else s[: n - 1] + "…"
