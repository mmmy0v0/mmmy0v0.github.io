# -*- coding: utf-8 -*-
"""Thin adapter around the crypto module supplied by module B."""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from pathlib import Path

from crypto.aes_utils import decrypt_file, encrypt_file, generate_aes_key
from crypto.hash_utils import calculate_sha256
from exceptions import CryptoError
from config import STATE_DIR


KEY_DIR = STATE_DIR / "keys"


class CryptoAdapter:
    def ensure_user_key(self, username, base_url):
        KEY_DIR.mkdir(parents=True, exist_ok=True)
        key_path = KEY_DIR / "{}.aes.key".format(_key_id(username, base_url))
        if not key_path.exists():
            key_path.write_bytes(generate_aes_key())
            _restrict_file(key_path)
        return key_path

    def encrypt_to_temp(self, source_path, username, base_url):
        source = Path(source_path).expanduser().resolve()
        if not source.exists() or not source.is_file():
            raise CryptoError("文件不存在或不是普通文件：{}".format(source))

        key = self._read_key(username, base_url)
        temp_dir = tempfile.TemporaryDirectory(prefix="ztfs_upload_")
        encrypted_path = Path(temp_dir.name) / (source.name + ".client.enc")

        try:
            encrypt_file(str(source), str(encrypted_path), key)
            digest = calculate_sha256(str(source))
        except Exception as exc:
            temp_dir.cleanup()
            raise CryptoError("文件加密失败：{}".format(exc)) from exc

        return temp_dir, encrypted_path, digest

    def decrypt_to_file(self, encrypted_path, output_path, username, base_url):
        encrypted = Path(encrypted_path).expanduser().resolve()
        output = Path(output_path).expanduser().resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        key = self._read_key(username, base_url)
        temp_fd, temp_path = tempfile.mkstemp(
            prefix=".ztfs_decrypt_",
            suffix=".tmp",
            dir=str(output.parent),
        )
        os.close(temp_fd)

        try:
            decrypt_file(str(encrypted), temp_path, key)
            os.replace(temp_path, output)
        except Exception as exc:
            try:
                os.remove(temp_path)
            except OSError:
                pass
            raise CryptoError("文件解密失败：{}".format(exc)) from exc

        return output

    def calculate_hash(self, file_path):
        try:
            return calculate_sha256(str(Path(file_path).expanduser().resolve()))
        except Exception as exc:
            raise CryptoError("计算文件SHA-256失败：{}".format(exc)) from exc

    def _read_key(self, username, base_url):
        key_path = self.ensure_user_key(username, base_url)
        key = key_path.read_bytes()
        if len(key) != 32:
            raise CryptoError("本地AES密钥长度异常，请检查：{}".format(key_path))
        return key


def _key_id(username, base_url):
    raw = "{}@{}".format(username, base_url.rstrip("/")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _restrict_file(path):
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass

