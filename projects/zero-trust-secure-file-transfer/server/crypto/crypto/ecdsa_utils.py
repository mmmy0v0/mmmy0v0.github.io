# -*- coding: utf-8 -*-
"""
ECDSA 签名工具模块
----------------
基于 pycryptodome 的 ECC (P-256 曲线) 实现文件签名与验签，
为零信任文件共享系统提供"文件来源不可否认性"保证。

架构定位：
    RSA 密钥对 → 用于数字信封（AES 密钥加解密）
    ECDSA 密钥对 → 用于签名/验签（身份认证 + 完整性）

注意：ECDSA 是椭圆曲线算法，在同等安全强度下密钥更短、签名更快。
P-256 曲线安全强度 ≈ RSA-3072，远高于项目 RSA-2048 的安全等级。
"""

import base64
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from Crypto.Hash import SHA256

_CURVE = "P-256"


def generate_ecdsa_keypair():
    key = ECC.generate(curve=_CURVE)
    private_key_pem = key.export_key(format="PEM")
    public_key_pem = key.public_key().export_key(format="PEM")
    return private_key_pem, public_key_pem


def save_private_key(private_key_pem, file_path, password):
    if isinstance(private_key_pem, str):
        private_key_pem = private_key_pem.encode("utf-8")
    key = ECC.import_key(private_key_pem)
    encrypted_pem = key.export_key(
        format="PEM",
        passphrase=password,
        protection="PBKDF2WithHMAC-SHA256AndAES256-CBC",
    )
    if isinstance(encrypted_pem, str):
        encrypted_pem = encrypted_pem.encode("utf-8")
    with open(file_path, "wb") as f:
        f.write(encrypted_pem)


def load_private_key(file_path, password):
    with open(file_path, "rb") as f:
        pem_data = f.read()
    return ECC.import_key(pem_data, passphrase=password)


def save_public_key(public_key_pem, file_path):
    if isinstance(public_key_pem, str):
        public_key_pem = public_key_pem.encode("utf-8")
    with open(file_path, "wb") as f:
        f.write(public_key_pem)


def load_public_key(file_path=None, pem_data=None):
    if pem_data is not None:
        data = pem_data if isinstance(pem_data, bytes) else pem_data.encode("utf-8")
    elif file_path:
        with open(file_path, "rb") as f:
            data = f.read()
    else:
        raise ValueError("必须提供 file_path 或 pem_data 中的一个")
    return ECC.import_key(data)


def sign_data(private_key, data: bytes) -> bytes:
    h = SHA256.new(data)
    signer = DSS.new(private_key, "fips-186-3")
    return signer.sign(h)


def sign_hash(private_key, hash_bytes: bytes) -> bytes:
    h = SHA256.new()
    h.update(hash_bytes)
    signer = DSS.new(private_key, "fips-186-3")
    return signer.sign(h)


def verify_signature(public_key, data: bytes, signature: bytes) -> bool:
    h = SHA256.new(data)
    verifier = DSS.new(public_key, "fips-186-3")
    try:
        verifier.verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False


def verify_hash_signature(public_key, hash_bytes: bytes, signature: bytes) -> bool:
    h = SHA256.new()
    h.update(hash_bytes)
    verifier = DSS.new(public_key, "fips-186-3")
    try:
        verifier.verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False


def signature_to_b64(signature: bytes) -> str:
    return base64.urlsafe_b64encode(signature).decode("ascii")


def b64_to_signature(b64_str: str) -> bytes:
    padding = 4 - len(b64_str) % 4
    if padding != 4:
        b64_str += "=" * padding
    return base64.urlsafe_b64decode(b64_str)