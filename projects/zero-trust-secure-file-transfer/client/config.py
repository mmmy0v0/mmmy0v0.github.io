# -*- coding: utf-8 -*-
"""Client configuration loading and persistence."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path


def _app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


APP_DIR = _app_dir()
STATE_DIR = APP_DIR / ".client_state"
CONFIG_PATH = STATE_DIR / "config.json"


@dataclass
class ClientConfig:
    base_url: str = "https://127.0.0.1:5000"
    timeout_seconds: int = 20

    @classmethod
    def load(cls) -> "ClientConfig":
        data = {}
        if CONFIG_PATH.exists():
            try:
                data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                data = {}

        base_url = os.environ.get("ZTFS_BASE_URL") or data.get("base_url") or cls.base_url
        base_url = base_url.replace("http://", "https://")
        timeout = data.get("timeout_seconds", cls.timeout_seconds)
        return cls(base_url=base_url.rstrip("/"), timeout_seconds=int(timeout))

    def save(self) -> None:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text(
            json.dumps(
                {
                    "base_url": self.base_url.rstrip("/"),
                    "timeout_seconds": self.timeout_seconds,
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )