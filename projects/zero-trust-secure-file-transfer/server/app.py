import os
import time
import ipaddress
from datetime import datetime, timedelta
from urllib.parse import quote

from flask import Flask, request, jsonify, send_file, g, Response
from flask_sqlalchemy import SQLAlchemy
from werkzeug.utils import secure_filename
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from config import Config
from models import db, User, Role, File, ShareRecord, AuditLog
from utils import (
    generate_jwt, require_jwt, require_role,
    generate_rsa_keypair, encrypt_file, decrypt_file,
    hash_password, verify_password,
    generate_2fa_secret, generate_2fa_qr, verify_2fa_code, sha256_hash,
    cn_now, rewrap_envelope_key,
    sign_file_hash, verify_file_signature,
)

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per hour"],
    storage_uri="memory://",
    app=None,
)


def _ensure_self_signed_cert(cert_path: str, key_path: str):
    if os.path.exists(cert_path) and os.path.exists(key_path):
        return
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, u"ZeroTrustFileShare"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"ZTFS"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow())
        .not_valid_after(datetime.utcnow() + timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(u"localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass

# ---------------------- 初始化Flask ----------------------
app = Flask(__name__)
app.config.from_object(Config)
app.config["SQLALCHEMY_DATABASE_URI"] = app.config["DB_URI"]
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
limiter.init_app(app)
db.init_app(app)


def _json_body():
    return request.get_json(silent=True) or {}


def _verify_current_password():
    """从 JSON body 取出 password 字段并校验当前用户密码。失败返回 (ok=False, msg)，成功返回 (ok=True, user)。"""
    data = _json_body()
    password = data.get("password") or ""
    user = User.query.get(g.current_user_id)
    if not user:
        return False, "用户不存在"
    if not verify_password(password, user.password_hash):
        return False, "密码错误"
    return True, user


# ---------------------- 审计日志钩子 ----------------------
@app.after_request
def log_audit(response):
    if request.path.startswith("/api/logs"):
        return response
    try:
        user_id = getattr(g, "current_user_id", None)
        username = None
        if user_id:
            user_obj = User.query.get(user_id)
            username = user_obj.username if user_obj else None
        audit = AuditLog(
            user_id=user_id,
            username=username,
            method=request.method,
            endpoint=request.path,
            status_code=response.status_code,
        )
        db.session.add(audit)
        db.session.commit()
    except Exception:
        db.session.rollback()
    return response


# ---------------------- 健康检查 ----------------------
@app.route("/api/health", methods=["GET"])
def health_check():
    return jsonify({"status": "ok", "msg": "零信任安全文件系统已启动"})


# ---------------------- 用户注册 ----------------------
@app.route("/api/register", methods=["POST"])
def register():
    data = _json_body()
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip()
    password = data.get("password") or ""
    role_name = (data.get("role") or "guest").strip()
    if not username or not email or not password:
        return jsonify({"code": 400, "msg": "用户名/邮箱/密码不能为空"}), 400
    if len(password) < 8:
        return jsonify({"code": 400, "msg": "密码长度至少8位"}), 400
    if len(username) > 50 or "@" not in email:
        return jsonify({"code": 400, "msg": "用户名过长或邮箱格式不正确"}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({"code": 400, "msg": "用户名已存在"}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({"code": 400, "msg": "邮箱已被注册"}), 400
    role = Role.query.filter_by(name=role_name).first()
    if not role:
        return jsonify({"code": 400, "msg": "角色不存在"}), 400
    keys_dir = os.path.join(app.config["UPLOAD_FOLDER"], "keys")
    os.makedirs(keys_dir, exist_ok=True)

    # 1. RSA 密钥对 —— 用于数字信封（AES 密钥加解密）
    private_key_path = os.path.join(keys_dir, f"{username}_private.pem")
    public_pem, _ = generate_rsa_keypair(private_key_path)

    # 2. ECDSA 密钥对 —— 用于签名/验签（文件来源不可否认性）
    ecdsa_priv_path = os.path.join(keys_dir, f"{username}_ecdsa_private.pem")
    from crypto.crypto import ecdsa_utils
    ecdsa_priv_pem, ecdsa_pub_pem = ecdsa_utils.generate_ecdsa_keypair()
    ecdsa_utils.save_private_key(ecdsa_priv_pem, ecdsa_priv_path, password="zero-trust-system")

    twofa_secret = generate_2fa_secret()
    new_user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
        role_id=role.id,
        rsa_public_key=public_pem,
        rsa_private_key_path=private_key_path,
        ecdsa_public_key=ecdsa_pub_pem.decode("utf-8") if isinstance(ecdsa_pub_pem, bytes) else ecdsa_pub_pem,
        ecdsa_private_key_path=ecdsa_priv_path,
        twofa_enabled=False,
        twofa_secret=twofa_secret,
    )
    db.session.add(new_user)
    db.session.commit()
    return jsonify({
        "code": 200,
        "msg": "注册成功",
        "twofa_secret": twofa_secret,
        "private_key_path": private_key_path,
    })


# ---------------------- 用户登录（支持2FA） ----------------------
@app.route("/api/login", methods=["POST"])
@limiter.limit("10 per minute")
def login():
    data = _json_body()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    twofa_code = (data.get("twofa_code") or "").strip() or None
    user = User.query.filter_by(username=username).first()
    if not user or not verify_password(password, user.password_hash):
        return jsonify({"code": 401, "msg": "用户名或密码错误"}), 401
    if user.twofa_enabled:
        if not twofa_code:
            return jsonify({"code": 402, "msg": "请输入2FA动态验证码", "need_2fa": True}), 402
        if not verify_2fa_code(user.twofa_secret, twofa_code):
            return jsonify({"code": 401, "msg": "2FA验证码错误"}), 401
    role_name = Role.query.get(user.role_id).name
    token = generate_jwt(user.id, role_name)
    return jsonify({
        "code": 200, "msg": "登录成功", "jwt": token, "role": role_name,
        "twofa_enabled": bool(user.twofa_enabled),
    })


# ---------------------- 开启2FA（返回二维码） ----------------------
@app.route("/api/enable-2fa", methods=["POST"])
@require_jwt
@limiter.limit("5 per minute")
def enable_2fa():
    ok, result = _verify_current_password()
    if not ok:
        return jsonify({"code": 401, "msg": result}), 401
    user = result
    new_secret = generate_2fa_secret()
    user.twofa_secret = new_secret
    user.twofa_enabled = True
    db.session.commit()
    qr_bytes = generate_2fa_qr(user.username, new_secret)
    return Response(qr_bytes, mimetype="image/png", headers={
        "Content-Disposition": f"inline; filename=qr_{user.username}.png"
    })


# ---------------------- 关闭2FA ----------------------
@app.route("/api/disable-2fa", methods=["POST"])
@require_jwt
@limiter.limit("5 per minute")
def disable_2fa():
    ok, result = _verify_current_password()
    if not ok:
        return jsonify({"code": 401, "msg": result}), 401
    user = result
    user.twofa_enabled = False
    user.twofa_secret = None
    db.session.commit()
    return jsonify({"code": 200, "msg": "已关闭2FA", "twofa_enabled": False})


# ---------------------- 当前用户信息 ----------------------
@app.route("/api/user/profile", methods=["GET"])
@require_jwt
def user_profile():
    user = User.query.get(g.current_user_id)
    if not user:
        return jsonify({"code": 404, "msg": "用户不存在"}), 404
    role_name = Role.query.get(user.role_id).name
    return jsonify({
        "code": 200,
        "username": user.username,
        "role": role_name,
        "twofa_enabled": bool(user.twofa_enabled),
    })


# ---------------------- 验证2FA后刷新JWT ----------------------
@app.route("/api/verify-2fa", methods=["POST"])
@require_jwt
@limiter.limit("10 per minute")
def verify_2fa_endpoint():
    data = _json_body()
    twofa_code = (data.get("twofa_code") or "").strip()
    user = User.query.get(g.current_user_id)
    role_name = Role.query.get(user.role_id).name
    if not user.twofa_enabled:
        new_token = generate_jwt(user.id, role_name)
        return jsonify({"code": 200, "msg": "未开启2FA，无需验证", "jwt": new_token})
    if not twofa_code or not verify_2fa_code(user.twofa_secret, twofa_code):
        return jsonify({"code": 401, "msg": "2FA验证码错误"}), 401
    new_token = generate_jwt(user.id, role_name)
    return jsonify({"code": 200, "msg": "2FA验证通过", "jwt": new_token})


# ---------------------- 获取当前2FA密钥QR（用于备份展示，不重新生成） ----------------------
@app.route("/api/2fa/current-qr", methods=["GET"])
@require_jwt
def get_current_2fa_qr():
    user = User.query.get(g.current_user_id)
    if not user or not user.twofa_enabled or not user.twofa_secret:
        return jsonify({"code": 404, "msg": "当前未开启2FA"}), 404
    qr_bytes = generate_2fa_qr(user.username, user.twofa_secret)
    return Response(qr_bytes, mimetype="image/png", headers={
        "Content-Disposition": f"inline; filename=qr_{user.username}_backup.png"
    })


# ---------------------- 文件上传 ----------------------
@app.route("/api/upload", methods=["POST"])
@require_role("admin", "member")
@limiter.limit("30 per minute")
def upload_file():
    if "file" not in request.files:
        return jsonify({"code": 400, "msg": "没有上传文件"}), 400
    file = request.files["file"]
    if not file or not file.filename:
        return jsonify({"code": 400, "msg": "文件名不能为空"}), 400
    safe_name = secure_filename(file.filename)
    if not safe_name:
        return jsonify({"code": 400, "msg": "文件名不合法"}), 400
    temp_path = os.path.join(app.config["UPLOAD_FOLDER"], "temp_" + safe_name)
    file.save(temp_path)
    user = User.query.get(g.current_user_id)
    # ===== SHA-256 完整性校验（存原文的哈希）=====
    try:
        plain_size = os.path.getsize(temp_path)
        with open(temp_path, "rb") as f:
            sha256_val = sha256_hash(f.read())
        enc_path, enc_aes_key, iv, tag = encrypt_file(temp_path, user.rsa_public_key)
        # ===== ECDSA 签名：owner 对 SHA-256 哈希签名，保证文件来源不可否认 =====
        ecdsa_sig = sign_file_hash(user.ecdsa_private_key_path, sha256_val)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)
    new_file = File(
        original_name=safe_name,
        encrypted_path=enc_path,
        encrypted_aes_key=enc_aes_key,
        iv=iv,
        tag=tag,
        owner_id=user.id,
        sha256=sha256_val,
        ecdsa_signature=ecdsa_sig,
        size=plain_size,
    )
    db.session.add(new_file)
    db.session.commit()
    return jsonify({"code": 200, "msg": "上传成功", "file_id": new_file.id})


# ---------------------- 文件下载 ----------------------
@app.route("/api/download/<int:file_id>", methods=["GET"])
@require_jwt
@limiter.limit("60 per minute")
def download_file(file_id):
    file = File.query.get(file_id)
    if not file:
        return jsonify({"code": 404, "msg": "文件不存在"}), 404
    user = User.query.get(g.current_user_id)
    share = ShareRecord.query.filter_by(file_id=file.id, shared_with_user_id=user.id).first()
    has_perm = (
        file.owner_id == user.id
        or file.is_public
        or (share is not None and cn_now() <= share.expire_at)
    )
    if not has_perm:
        if share is not None:
            return jsonify({"code": 403, "msg": "共享已过期"}), 403
        return jsonify({"code": 403, "msg": "权限不足"}), 403

    # 方案一：跨用户下载时，把信封 AES 密钥重包装为"下载者公钥"
    if file.owner_id == user.id:
        aes_key_b64 = file.encrypted_aes_key
    else:
        owner = User.query.get(file.owner_id)
        if not owner:
            return jsonify({"code": 500, "msg": "文件所有者不存在"}), 500
        aes_key_b64 = rewrap_envelope_key(
            file.encrypted_aes_key,
            owner.rsa_private_key_path,
            user.rsa_public_key,
        )
    try:
        plaintext = decrypt_file(
            encrypted_path=file.encrypted_path,
            encrypted_aes_key_b64=aes_key_b64,
            iv_b64=file.iv,
            tag_b64=file.tag,
            private_key_path=user.rsa_private_key_path,
        )
    except Exception as e:
        return jsonify({"code": 500, "msg": f"解密失败：{str(e)}"}), 500

    # ===== ECDSA 验签：先验证 owner 的签名（来源可信？）=====
    owner = User.query.get(file.owner_id)
    if owner and file.ecdsa_signature:
        actual_sha256 = sha256_hash(plaintext)
        sig_ok = verify_file_signature(owner.ecdsa_public_key, actual_sha256, file.ecdsa_signature)
        if not sig_ok:
            return jsonify({"code": 500, "msg": "文件来源验证失败（ECDSA 签名无效，可能被篡改或伪造）"}), 500
    # ===== SHA-256 完整性校验（解密后比对明文哈希）=====
    actual_sha256 = sha256_hash(plaintext)
    if actual_sha256 != file.sha256:
        return jsonify({"code": 500, "msg": "文件完整性校验失败（可能被篡改）"}), 500

    # ===== 写入可配置下载暂存目录，流式发送后自动删除 =====
    download_dir = app.config["DOWNLOAD_FOLDER"]
    os.makedirs(download_dir, exist_ok=True)
    _sweep_stale_downloads(download_dir)
    staging_name = "dl_{}_{}_{}".format(user.id, file.id, secure_filename(file.original_name) or "file.bin")
    staging_path = os.path.join(download_dir, staging_name)
    with open(staging_path, "wb") as f:
        f.write(plaintext)

    def generate():
        try:
            with open(staging_path, "rb") as f:
                while True:
                    chunk = f.read(64 * 1024)
                    if not chunk:
                        break
                    yield chunk
        finally:
            try:
                if os.path.exists(staging_path):
                    os.remove(staging_path)
            except OSError:
                pass

    return Response(
        generate(),
        headers={
            "Content-Disposition": "attachment; filename*=UTF-8''{}".format(
                quote(file.original_name)
            )
        },
        content_type="application/octet-stream",
    )


def _sweep_stale_downloads(download_dir, max_age_seconds=600):
    """清理超过 max_age 未删除的下载暂存文件（防进程异常退出导致明文残留）"""
    try:
        now = time.time()
        for name in os.listdir(download_dir):
            if not name.startswith("dl_"):
                continue
            path = os.path.join(download_dir, name)
            try:
                if now - os.path.getmtime(path) > max_age_seconds:
                    os.remove(path)
            except OSError:
                pass
    except OSError:
        pass


# ---------------------- 文件列表 ----------------------
@app.route("/api/files", methods=["GET"])
@require_jwt
def list_files():
    user_id = g.current_user_id

    own = File.query.filter_by(owner_id=user_id).all()
    valid_shares = ShareRecord.query.filter(
        ShareRecord.shared_with_user_id == user_id,
        ShareRecord.expire_at > cn_now(),
    ).all()
    shared_ids = {s.file_id for s in valid_shares}
    shared = File.query.filter(File.id.in_(shared_ids)).all() if shared_ids else []
    merged = {f.id: f for f in own + shared}
    files = sorted(merged.values(), key=lambda f: f.created_at, reverse=True)

    result = []
    for f in files:
        owner = User.query.get(f.owner_id)
        result.append({
            "file_id": f.id,
            "original_name": f.original_name,
            "owner_id": f.owner_id,
            "owner_name": owner.username if owner else "unknown",
            "sha256": f.sha256,
            "size": f.size or 0,
            "is_public": bool(f.is_public),
            "is_shared": bool(f.owner_id != user_id and f.id in shared_ids),
            "created_at": f.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        })
    return jsonify({"code": 200, "msg": "获取成功", "data": result})


# ---------------------- 文件共享 ----------------------
@app.route("/api/share/<int:file_id>", methods=["POST"])
@require_role("admin", "member")
def share_file(file_id):
    data = _json_body()
    shared_to_username = (data.get("username") or "").strip()
    expire_hours = data.get("expire_hours", 24)

    try:
        expire_hours = int(expire_hours)
    except (TypeError, ValueError):
        return jsonify({"code": 400, "msg": "有效期小时数必须是数字"}), 400
    if expire_hours < 1 or expire_hours > 720:
        return jsonify({"code": 400, "msg": "有效期小时数范围：1-720"}), 400

    file = File.query.get(file_id)
    if not file:
        return jsonify({"code": 404, "msg": "文件不存在"}), 404
    if file.owner_id != g.current_user_id:
        return jsonify({"code": 403, "msg": "只能共享自己的文件"}), 403
    if not shared_to_username:
        return jsonify({"code": 400, "msg": "接收用户名不能为空"}), 400
    target_user = User.query.filter_by(username=shared_to_username).first()
    if not target_user:
        return jsonify({"code": 404, "msg": "用户不存在"}), 404
    if target_user.id == g.current_user_id:
        return jsonify({"code": 400, "msg": "不能共享给自己"}), 400

    # 重复共享同一文件给同一用户时，仅更新有效期
    share_record = ShareRecord.query.filter_by(
        file_id=file.id, shared_with_user_id=target_user.id
    ).first()
    if share_record:
        share_record.expire_at = cn_now() + timedelta(hours=expire_hours)
    else:
        share_record = ShareRecord(
            file_id=file.id,
            shared_with_user_id=target_user.id,
            expire_at=cn_now() + timedelta(hours=expire_hours),
        )
        db.session.add(share_record)
    db.session.commit()
    return jsonify({"code": 200, "msg": f"已共享给{shared_to_username}（{expire_hours}小时）"})


# ---------------------- 删除文件 ----------------------
@app.route("/api/file/<int:file_id>", methods=["DELETE"])
@require_jwt
@limiter.limit("10 per minute")
def delete_file(file_id):
    ok, result = _verify_current_password()
    if not ok:
        return jsonify({"code": 401, "msg": result}), 401
    user = result
    file_obj = File.query.get(file_id)
    if not file_obj:
        return jsonify({"code": 404, "msg": "文件不存在"}), 404
    if file_obj.owner_id != user.id:
        return jsonify({"code": 403, "msg": "权限不足，只能删除自己的文件"}), 403

    ShareRecord.query.filter_by(file_id=file_obj.id).delete()
    enc_path = file_obj.encrypted_path
    db.session.delete(file_obj)
    db.session.commit()

    try:
        if enc_path and os.path.exists(enc_path):
            os.remove(enc_path)
    except OSError:
        pass

    return jsonify({"code": 200, "msg": "文件已删除"})


# ---------------------- 审计日志（组3接口） ----------------------
@app.route("/api/logs", methods=["GET"])
@require_role("admin")
def list_logs():
    limit = 20
    rows = AuditLog.query.order_by(AuditLog.id.desc()).limit(limit).all()
    data = [{
        "id": r.id,
        "username": r.username or "anonymous",
        "method": r.method,
        "endpoint": r.endpoint,
        "status_code": r.status_code,
        "time": r.timestamp.strftime("%H:%M:%S") if r.timestamp else "",
    } for r in rows]
    return jsonify({"code": 200, "msg": "获取成功", "data": data})


# ---------------------- 启动 ----------------------
if __name__ == "__main__":
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.config["DOWNLOAD_FOLDER"], exist_ok=True)
    _ensure_self_signed_cert(app.config["CERT_FILE"], app.config["KEY_FILE"])
    with app.app_context():
        db.create_all()
    print("[TLS] HTTPS enabled (TLS 1.3 enforced). Self-signed cert:", app.config["CERT_FILE"])
    import ssl as _ssl
    _ssl_ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    _ssl_ctx.minimum_version = _ssl.TLSVersion.TLSv1_3
    _ssl_ctx.load_cert_chain(app.config["CERT_FILE"], app.config["KEY_FILE"])
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
        use_reloader=False,
        threaded=True,
        ssl_context=_ssl_ctx,
    )