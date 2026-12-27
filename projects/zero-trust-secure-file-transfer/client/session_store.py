# -*- coding: utf-8 -*-
"""Local JWT session persistence."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from config import STATE_DIR


SESSION_PATH = STATE_DIR / "session.json"


@dataclass
class Session:
    username: str
    role: str
    token: str
    base_url: str
    twofa_enabled: bool = False


class SessionStore:
    def load(self) -> Optional[Session]:
        if not SESSION_PATH.exists():
            return None
        try:
            data = json.loads(SESSION_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return None

        token = data.get("token")
        username = data.get("username")
        if not token or not username:
            return None
        return Session(
            username=username,
            role=data.get("role", ""),
            token=token,
            base_url=data.get("base_url", ""),
            twofa_enabled=data.get("twofa_enabled", False),
        )

    def save(self, session: Session) -> None:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        SESSION_PATH.write_text(
            json.dumps(session.__dict__, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        _restrict_file(SESSION_PATH)

    def clear(self) -> None:
        if SESSION_PATH.exists():
            SESSION_PATH.unlink()


def _restrict_file(path: Path) -> None:
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass