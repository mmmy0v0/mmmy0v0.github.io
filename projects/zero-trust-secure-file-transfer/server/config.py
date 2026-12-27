import os
import secrets
from datetime import timedelta

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    key_path = os.path.join(_BASE_DIR, ".secret_key")
    if os.path.exists(key_path):
        with open(key_path, "r", encoding="utf-8") as f:
            return f.read().strip()
    new_key = secrets.token_urlsafe(48)
    with open(key_path, "w", encoding="utf-8") as f:
        f.write(new_key)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return new_key


class Config:
    SECRET_KEY = _load_or_create_secret_key()
    JWT_EXPIRY = timedelta(hours=1)

    CERT_FILE = os.environ.get("ZTFS_CERT_FILE", os.path.join(_BASE_DIR, "cert.pem"))
    KEY_FILE = os.environ.get("ZTFS_KEY_FILE", os.path.join(_BASE_DIR, "key.pem"))

    RATELIMIT_STORAGE_URL = os.environ.get("ZTFS_RATELIMIT_STORAGE", "memory://")

    AES_KEY_SIZE = 32
    AES_IV_SIZE = 12
    RSA_KEY_SIZE = 2048
    DB_URI = "sqlite:///project.db"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    UPLOAD_FOLDER = os.path.join(_BASE_DIR, "uploads")
    DOWNLOAD_FOLDER = os.environ.get(
        "ZTFS_DOWNLOAD_FOLDER",
        os.path.join(_BASE_DIR, "downloads"),
    )
    MAX_CONTENT_LENGTH = 100 * 1024 * 1024