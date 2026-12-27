# ============================================================
# utils.py —— 全组公共工具库（用户认证与权限管理模块）
# 作者：xxx（你的名字）
# 功能：JWT认证、RBAC权限、bcrypt密码加密、2FA双因素认证、
#       加密解密（调组2 crypto 模块）
# ============================================================

import os, io, datetime, hashlib, tempfile, base64
from functools import wraps
from flask import request, jsonify, g, current_app
import jwt              # PyJWT 库（JWT生成/验证）
import bcrypt           # 密码加盐哈希
import pyotp            # TOTP 双因素认证
import qrcode           # 生成二维码

# ====== 导入组2的加密模块 ======
import sys
_PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
_CRYPTO_DIR = os.path.join(_PROJECT_ROOT, "crypto", "crypto")
sys.path.insert(0, _PROJECT_ROOT)
sys.path.insert(0, _CRYPTO_DIR)

from crypto.crypto import aes_utils, rsa_utils, envelope, hash_utils, ecdsa_utils

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA as CryptoRSA
import base64 as _b64

# ============================================================
# 北京时间工具（审计/时效统一用 UTC+8，无夏令时）
# ============================================================

def cn_now():
    """返回北京时间（UTC+8）。用于审计时间戳与共享有效期，保证与本地时间一致。"""
    return datetime.datetime.utcnow() + datetime.timedelta(hours=8)


def _resolve_private_key_path(db_path: str) -> str:
    """
    数据库里存的私钥路径是生成时机器上的绝对路径，换机器部署后会失效。
    本函数先按原路径尝试，找不到则 fallback 到当前服务端 UPLOAD_FOLDER/keys/ 下
    的同名文件，确保跨机器部署后 rewrap/decrypt 仍能正常工作。
    """
    if db_path and os.path.exists(db_path):
        return db_path
    keys_dir = os.path.join(current_app.config["UPLOAD_FOLDER"], "keys")
    filename = os.path.basename(db_path) if db_path else ""
    candidate = os.path.join(keys_dir, filename) if filename else ""
    if candidate and os.path.exists(candidate):
        return candidate
    return db_path or ""


def sign_file_hash(ecdsa_private_key_path: str, sha256_hex: str) -> str:
    """
    对文件 SHA-256 哈希做 ECDSA 签名。

    Args:
        ecdsa_private_key_path (str): ECDSA 私钥文件路径（自动 fallback）
        sha256_hex (str): 64 字符的十六进制 SHA-256 哈希

    Returns:
        str: URL-safe base64 编码的签名
    """
    resolved = _resolve_private_key_path(ecdsa_private_key_path)
    private_key = ecdsa_utils.load_private_key(resolved, password="zero-trust-system")
    hash_bytes = bytes.fromhex(sha256_hex)
    sig = ecdsa_utils.sign_hash(private_key, hash_bytes)
    return ecdsa_utils.signature_to_b64(sig)


def verify_file_signature(ecdsa_public_key_pem: str, sha256_hex: str, signature_b64: str) -> bool:
    """
    验证文件 SHA-256 哈希的 ECDSA 签名。

    Args:
        ecdsa_public_key_pem (str): owner 的 ECDSA 公钥 PEM 文本
        sha256_hex (str): 解密后重新计算的 SHA-256 哈希
        signature_b64 (str): 数据库中存的 base64 签名

    Returns:
        bool: True=签名有效（来源可信 + 未被篡改）
    """
    try:
        pubkey = ecdsa_utils.load_public_key(pem_data=ecdsa_public_key_pem)
        hash_bytes = bytes.fromhex(sha256_hex)
        sig = ecdsa_utils.b64_to_signature(signature_b64)
        return ecdsa_utils.verify_hash_signature(pubkey, hash_bytes, sig)
    except Exception:
        return False


def rewrap_envelope_key(encrypted_aes_key_b64, owner_private_key_path, recipient_public_pem):
    """
    数字信封密钥重包装（修复跨用户解密失败）：
    文件上传时 AES 密钥被"所有者公钥"包装；共享/公开/管理员下载时，
    先用所有者私钥解出 AES 密钥，再用下载者公钥重新包装，
    使下载者能用自己的私钥打开信封。iv/tag 与密文保持不变。
    """
    owner_private_key_path = _resolve_private_key_path(owner_private_key_path)
    owner_private = rsa_utils.load_private_key(owner_private_key_path, password="zero-trust-system")
    encrypted_key = base64.b64decode(encrypted_aes_key_b64)
    aes_key = PKCS1_OAEP.new(owner_private).decrypt(encrypted_key)
    if isinstance(recipient_public_pem, str):
        recipient_public_pem = recipient_public_pem.encode("utf-8")
    recipient_public = CryptoRSA.import_key(recipient_public_pem)
    new_wrapped = PKCS1_OAEP.new(recipient_public).encrypt(aes_key)
    return base64.b64encode(new_wrapped).decode()

# ============================================================
# 第一部分：JWT 无状态认证（永不信任→始终验证）
# ============================================================

def generate_jwt(user_id, role_name):
    """登录成功后颁发 JWT 令牌，payload 含 uid/role/exp"""
    payload = {
        "uid": user_id,
        "role": role_name,
        "exp": datetime.datetime.utcnow() + current_app.config["JWT_EXPIRY"],
        "iat": datetime.datetime.utcnow()
    }
    return jwt.encode(payload, current_app.config["SECRET_KEY"], algorithm="HS256")

def require_jwt(f):
    """装饰器：强制验证 JWT 令牌（所有业务接口必须套）"""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            return jsonify({"code": 401, "msg": "未登录，零信任拒绝访问"}), 401
        token = auth_header.split(" ")[1]
        try:
            payload = jwt.decode(token, current_app.config["SECRET_KEY"], algorithms=["HS256"])
            g.current_user_id = payload["uid"]
            g.current_user_role = payload["role"]
        except jwt.ExpiredSignatureError:
            return jsonify({"code": 401, "msg": "JWT已过期，请重新登录"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"code": 401, "msg": "JWT无效"}), 401
        return f(*args, **kwargs)
    return decorated

def require_role(*allowed_roles):
    """装饰器：先验JWT，再验角色是否在允许列表（最小权限）"""
    def decorator(f):
        @wraps(f)
        @require_jwt
        def decorated(*args, **kwargs):
            if g.current_user_role not in allowed_roles:
                return jsonify({"code": 403, "msg": f"权限不足，仅允许：{list(allowed_roles)}"}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator

# ============================================================
# 第二部分：bcrypt 密码加盐哈希（假设入侵）
# ============================================================

def hash_password(password: str) -> str:
    """密码加盐哈希存储（存 $2b$12$... 乱码，绝不存明文）"""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_password(password: str, password_hash: str) -> bool:
    """验证密码是否匹配"""
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))

# ============================================================
# 第三部分：TOTP 双因素认证（多一层验证）
# ============================================================

def generate_2fa_secret() -> str:
    """生成 TOTP 密钥（注册时自动生成，存数据库）"""
    return pyotp.random_base32()

def generate_2fa_qr(username: str, secret: str) -> bytes:
    """生成绑定二维码 PNG（手机 Authenticator App 扫码用）"""
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=username, issuer_name="零信任实训系统")
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()

def verify_2fa_code(secret: str, code: str) -> bool:
    """验证动态码（valid_window=1 允许前后30秒容错）"""
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=1)


# ============================================================
# 第四部分：RSA 密钥对生成（调组2 rsa_utils）
# 兼容 app.py 原来的调用方式
# ============================================================

def generate_rsa_keypair(private_key_path=None):
    """
    生成 RSA-2048 密钥对
    private_key_path: 如果传了，把私钥存到这个文件
    返回: (public_pem_bytes, private_key_path_or_bytes)
    """
    private_key, public_key = rsa_utils.generate_rsa_keypair()
    if private_key_path:
        os.makedirs(os.path.dirname(private_key_path), exist_ok=True)
        rsa_utils.save_private_key(private_key, private_key_path, password="zero-trust-system")
        return public_key, private_key_path
    return public_key, private_key

# ============================================================
# 第五部分：文件加密/解密（调组2 envelope 数字信封）
# 完全兼容 app.py 原来的调用方式！
# ============================================================

def encrypt_file(file_path, rsa_public_key):
    """
    数字信封加密文件（零信任核心：RSA加密AES密钥）
    兼容 app.py 第150行调用：enc_path, enc_aes_key, iv, tag = encrypt_file(temp_path, rsa_pub)
    
    返回: (encrypted_file_path, encrypted_aes_key_base64, iv_base64, tag_base64)
    """
    # 1. 调组2的数字信封
    env = envelope.create_envelope(file_path, rsa_public_key)
    
    # 2. 把密文保存到 uploads 目录（随机前缀避免同名文件覆盖）
    enc_filename = "enc_" + os.urandom(4).hex() + "_" + os.path.basename(file_path)
    enc_path = os.path.join(current_app.config["UPLOAD_FOLDER"], enc_filename)
    with open(enc_path, "wb") as f:
        f.write(env["ciphertext"])
    
    # 3. base64 编码存数据库
    enc_key_b64 = base64.b64encode(env["encrypted_key"]).decode()
    iv_b64 = base64.b64encode(env["nonce"]).decode()
    tag_b64 = base64.b64encode(env["tag"]).decode()
    
    return enc_path, enc_key_b64, iv_b64, tag_b64

def decrypt_file(encrypted_path=None, encrypted_aes_key_b64=None, 
                 iv_b64=None, tag_b64=None, private_key_path=None):
    """
    数字信封解密文件
    兼容 app.py 第184行调用：
        decrypt_file(encrypted_path=..., encrypted_aes_key_b64=..., 
                     iv_b64=..., tag_b64=..., private_key_path=...)
    
    返回: bytes（解密后的文件内容）
    """
    # 1. 读私钥（路径 fallback，兼容 owner 下载自己文件的场景）
    private_key_path = _resolve_private_key_path(private_key_path)
    private_key = rsa_utils.load_private_key(private_key_path, password="zero-trust-system")
    
    # 2. base64 解码
    encrypted_key = base64.b64decode(encrypted_aes_key_b64)
    nonce = base64.b64decode(iv_b64)
    tag = base64.b64decode(tag_b64)
    
    # 3. 读密文
    with open(encrypted_path, "rb") as f:
        ciphertext = f.read()
    
    # 4. 组装数字信封，调组2的解密
    envelope_data = {
        "encrypted_key": encrypted_key,
        "nonce": nonce,
        "tag": tag,
        "ciphertext": ciphertext
    }
    return envelope.open_envelope(envelope_data, private_key)

def sha256_hash(file_bytes: bytes) -> str:
    """SHA-256 哈希（完整性校验，调组2 hash_utils）"""
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
    tmp.write(file_bytes)
    tmp.close()
    try:
        return hash_utils.calculate_sha256(tmp.name)
    finally:
        os.unlink(tmp.name)