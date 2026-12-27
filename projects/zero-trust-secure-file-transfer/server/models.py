from flask_sqlalchemy import SQLAlchemy
from utils import cn_now

# Flask-SQLAlchemy实例（app初始化时绑定）
db = SQLAlchemy()

# ---------------------- 1. 角色表（RBAC核心：最小权限） ----------------------
class Role(db.Model):
    __tablename__ = "roles"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)
    description = db.Column(db.String(256))

# ---------------------- 2. 用户表 ----------------------
class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)  # 分工要求：加邮箱
    password_hash = db.Column(db.String(256), nullable=False)  # bcrypt加密
    role_id = db.Column(db.Integer, db.ForeignKey("roles.id"), nullable=False)
    rsa_public_key = db.Column(db.Text, nullable=False)
    rsa_private_key_path = db.Column(db.String(256), nullable=False)
    # ECDSA 签名密钥对（与 RSA 分离，专用于签名/验签，实现不可否认性）
    ecdsa_public_key = db.Column(db.Text, nullable=False)
    ecdsa_private_key_path = db.Column(db.String(256), nullable=False)
    # 2FA双因素认证字段
    twofa_enabled = db.Column(db.Boolean, default=False)
    twofa_secret = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime, default=cn_now)  # 北京时间

# ---------------------- 3. 文件表 ----------------------
class File(db.Model):
    __tablename__ = "files"
    id = db.Column(db.Integer, primary_key=True)
    original_name = db.Column(db.String(256), nullable=False)
    encrypted_path = db.Column(db.String(512), nullable=False)
    encrypted_aes_key = db.Column(db.Text, nullable=False)
    iv = db.Column(db.String(24), nullable=False)
    tag = db.Column(db.String(24), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    sha256 = db.Column(db.String(64), nullable=False)
    ecdsa_signature = db.Column(db.Text, nullable=False, default="")  # owner 对 sha256 的 ECDSA 签名 (base64)
    size = db.Column(db.Integer, default=0)  # 明文大小（字节）
    is_public = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=cn_now)  # 北京时间

# ---------------------- 4. 共享记录表 ----------------------
class ShareRecord(db.Model):
    __tablename__ = "share_records"
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("files.id"), nullable=False)
    shared_with_user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    expire_at = db.Column(db.DateTime, nullable=False)
    created_at = db.Column(db.DateTime, default=cn_now)  # 北京时间

# ---------------------- 5. 审计日志表 ----------------------
class AuditLog(db.Model):
    __tablename__ = "audit_logs"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=True)
    username = db.Column(db.String(50), nullable=True)
    method = db.Column(db.String(10), nullable=False)
    endpoint = db.Column(db.String(256), nullable=False)
    status_code = db.Column(db.Integer, nullable=False)
    timestamp = db.Column(db.DateTime, default=cn_now)  # 北京时间