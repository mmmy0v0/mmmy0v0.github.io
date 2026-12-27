import os
from app import app
from models import db, User, Role
from utils import hash_password, generate_rsa_keypair, generate_2fa_secret
from crypto.crypto import ecdsa_utils

with app.app_context():
    # 清表重建
    db.drop_all()
    db.create_all()
    print("[OK] 数据库表已创建")

    # 插入角色
    roles = [
        Role(name="admin", description="超级管理员"),
        Role(name="member", description="普通成员"),
        Role(name="guest", description="访客")
    ]
    db.session.add_all(roles)
    db.session.commit()
    print("[OK] 角色已创建：admin/member/guest")

    # 插入测试用户（带email和2FA密钥）
    keys_dir = os.path.join(app.config["UPLOAD_FOLDER"], "keys")
    os.makedirs(keys_dir, exist_ok=True)

    test_users = [
        {"username": "admin", "email": "admin@zero-trust.com", "password": "admin123", "role": "admin"},
        {"username": "student01", "email": "student01@zero-trust.com", "password": "student123", "role": "member"},
        {"username": "student02", "email": "student02@zero-trust.com", "password": "student123", "role": "member"},
        {"username": "guest01", "email": "guest01@zero-trust.com", "password": "guest123", "role": "guest"}
    ]

    for u in test_users:
        role = Role.query.filter_by(name=u["role"]).first()

        # 1. RSA 密钥对 —— 数字信封
        private_key_path = os.path.join(keys_dir, f"{u['username']}_private.pem")
        public_pem, _ = generate_rsa_keypair(private_key_path)

        # 2. ECDSA 密钥对 —— 签名/验签
        ecdsa_priv_path = os.path.join(keys_dir, f"{u['username']}_ecdsa_private.pem")
        ecdsa_priv_pem, ecdsa_pub_pem = ecdsa_utils.generate_ecdsa_keypair()
        ecdsa_utils.save_private_key(ecdsa_priv_pem, ecdsa_priv_path, password="zero-trust-system")

        twofa_secret = generate_2fa_secret()
        new_user = User(
            username=u["username"],
            email=u["email"],
            password_hash=hash_password(u["password"]),  # bcrypt加密
            role_id=role.id,
            rsa_public_key=public_pem,
            rsa_private_key_path=private_key_path,
            ecdsa_public_key=ecdsa_pub_pem.decode("utf-8") if isinstance(ecdsa_pub_pem, bytes) else ecdsa_pub_pem,
            ecdsa_private_key_path=ecdsa_priv_path,
            twofa_enabled=False,
            twofa_secret=twofa_secret
        )
        db.session.add(new_user)
        db.session.commit()
        print(f"[OK] 用户已创建：{u['username']}（email: {u['email']}, 角色: {u['role']}）")

    print("\n[OK] 初始化完成。运行 python app.py 启动服务。")