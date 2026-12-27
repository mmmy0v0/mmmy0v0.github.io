# -*- coding: utf-8 -*-
"""Local upload history used when the current server lacks a list endpoint."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from config import STATE_DIR


HISTORY_PATH = STATE_DIR / "upload_history.json"


class HistoryStore:
    def _load_all(self) -> dict:
        if not HISTORY_PATH.exists():
            return {}
        try:
            data = json.loads(HISTORY_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
        return data if isinstance(data, dict) else {}

    def add_upload(
        self,
        username,
        base_url,
        file_id,
        original_name,
        plaintext_sha256,
        ciphertext_sha256=None,
    ):
        data = self._load_all()
        key = _history_key(username, base_url)
        records = data.setdefault(key, [])
        records.append(
            {
                "id": file_id,
                "original_name": original_name,
                "plaintext_sha256": plaintext_sha256,
                "client_ciphertext_sha256": ciphertext_sha256,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "source": "local-cache",
            }
        )
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        HISTORY_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def list_for_user(self, username, base_url):
        data = self._load_all()
        return data.get(_history_key(username, base_url), [])

    def find_by_file_id(self, username, base_url, file_id):
        for record in self.list_for_user(username, base_url):
            if str(record.get("id")) == str(file_id):
                return record
        return None


def _history_key(username, base_url):
    return "{}@{}".format(username, base_url.rstrip("/"))