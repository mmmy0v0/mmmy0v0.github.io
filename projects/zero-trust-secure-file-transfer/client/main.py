# -*- coding: utf-8 -*-
"""Browser-based client for the zero-trust file service."""

from __future__ import annotations

import base64
import os
import socket
import sys
import tempfile
from datetime import timedelta
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session as browser_session,
    url_for,
)
from werkzeug.utils import secure_filename

from api_client import ApiClient
from config import ClientConfig
from crypto_adapter import CryptoAdapter
from exceptions import ApiError, ClientError, NetworkError, NotLoggedInError, TwoFactorRequired
from history_store import HistoryStore
from session_store import Session, SessionStore



def resource_path(relative_path: str) -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / relative_path
    return Path(__file__).resolve().parent / relative_path
app = Flask(__name__, template_folder=str(resource_path("templates")))
app.secret_key = os.environ.get("ZTFS_WEB_SECRET", "ztfs-web-secret-2026")
app.permanent_session_lifetime = timedelta(days=7)

CONFIG = ClientConfig.load()
SESSION_STORE = SessionStore()
HISTORY_STORE = HistoryStore()
CRYPTO = CryptoAdapter()


def current_session():
    token = browser_session.get("token")
    username = browser_session.get("username")
    base_url = browser_session.get("base_url")
    role = browser_session.get("role", "")
    twofa_enabled = browser_session.get("twofa_enabled", False)
    if token and username and base_url == CONFIG.base_url:
        return Session(
            username=username, role=role, token=token,
            base_url=base_url, twofa_enabled=bool(twofa_enabled),
        )

    saved = SESSION_STORE.load()
    if saved and saved.base_url == CONFIG.base_url:
        _apply_browser_session(saved)
        return saved
    return None


def _apply_browser_session(session_obj):
    browser_session.clear()
    browser_session.update(
        {
            "username": session_obj.username,
            "role": session_obj.role,
            "token": session_obj.token,
            "base_url": session_obj.base_url,
            "twofa_enabled": session_obj.twofa_enabled,
        }
    )
    browser_session.permanent = True


def _clear_sessions():
    browser_session.clear()
    SESSION_STORE.clear()


def _save_login(session_obj):
    _apply_browser_session(session_obj)
    SESSION_STORE.save(session_obj)


def get_api_client(auth=True):
    sess = current_session() if auth else None
    token = sess.token if sess else None
    return ApiClient(CONFIG.base_url, CONFIG.timeout_seconds, token=token)


def require_login(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_session() is None:
            flash("请先登录。", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def common_context(**extra):
    sess = current_session()
    data = {
        "service_url": CONFIG.base_url,
        "session_user": sess,
    }
    data.update(extra)
    return data


def _redirect_on_auth_error(exc):
    if isinstance(exc, ApiError) and exc.status_code == 401:
        _clear_sessions()
        flash(str(exc), "error")
        return redirect(url_for("login"))
    return None


@app.before_request
def _bootstrap_session():
    if current_session() is None:
        return


@app.route("/")
def index():
    if current_session():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_session():
        return redirect(url_for("dashboard"))

    username = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        twofa_code = request.form.get("twofa_code", "").strip() or None
        if not username or not password:
            flash("用户名和密码不能为空。", "error")
        else:
            api = get_api_client(auth=False)
            try:
                result = api.login(username, password, twofa_code=twofa_code)
                sess = Session(
                    username=username,
                    role=result.get("role", ""),
                    token=result["token"],
                    base_url=CONFIG.base_url,
                    twofa_enabled=bool(result.get("twofa_enabled", False)),
                )
                _save_login(sess)
                CRYPTO.ensure_user_key(username, CONFIG.base_url)
                flash("登录成功。", "success")
                return redirect(url_for("dashboard"))
            except TwoFactorRequired as exc:
                flash(str(exc), "warning")
            except ApiError as exc:
                flash(str(exc), "error")
            except NetworkError as exc:
                flash(str(exc), "error")

    return render_template("login.html", username=username, **common_context())


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_session():
        return redirect(url_for("dashboard"))

    result = None
    form = {"username": "", "email": "", "role": "guest"}
    if request.method == "POST":
        form = {
            "username": request.form.get("username", "").strip(),
            "email": request.form.get("email", "").strip(),
            "role": request.form.get("role", "guest").strip() or "guest",
        }
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if not form["username"] or not form["email"] or not password:
            flash("用户名、邮箱和密码不能为空。", "error")
        elif password != confirm:
            flash("两次输入的密码不一致。", "error")
        else:
            api = get_api_client(auth=False)
            try:
                result = api.register(form["username"], form["email"], password, role=form["role"])
                flash("注册成功。", "success")
            except ApiError as exc:
                flash(str(exc), "error")
            except NetworkError as exc:
                flash(str(exc), "error")

    return render_template("register.html", form=form, result=result, **common_context())


@app.route("/dashboard")
@require_login
def dashboard():
    sess = current_session()
    api = get_api_client()
    try:
        profile = api.get_profile()
        sess.twofa_enabled = bool(profile.get("twofa_enabled", sess.twofa_enabled))
        _save_login(sess)
    except (ApiError, NetworkError):
        pass

    files = []
    local_records = HISTORY_STORE.list_for_user(sess.username, CONFIG.base_url)
    try:
        files = api.list_files()
    except ApiError as exc:
        redirect_response = _redirect_on_auth_error(exc)
        if redirect_response:
            return redirect_response
        flash(str(exc), "error")
    except NetworkError as exc:
        flash(str(exc), "error")

    logs = []
    if sess.role == "admin":
        try:
            logs = api.list_logs()
        except (ApiError, NetworkError):
            pass

    return render_template(
        "dashboard.html",
        files=files,
        local_records=local_records,
        logs=logs,
        **common_context(),
    )


@app.route("/settings/server", methods=["POST"])
def update_server():
    new_url = request.form.get("base_url", "").strip().rstrip("/")
    if not new_url:
        flash("服务端地址不能为空。", "error")
        return redirect(request.referrer or url_for("login"))

    global CONFIG
    CONFIG.base_url = new_url
    CONFIG.save()
    _clear_sessions()
    flash("服务端地址已更新，请重新登录。", "info")
    return redirect(url_for("login"))


@app.route("/upload", methods=["POST"])
@require_login
def upload():
    sess = current_session()
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        flash("请选择要上传的文件。", "error")
        return redirect(url_for("dashboard"))

    safe_name = secure_filename(uploaded.filename) or "upload.bin"
    try:
        with tempfile.TemporaryDirectory(prefix="ztfs_src_") as source_tmp:
            source_path = Path(source_tmp) / safe_name
            uploaded.save(source_path)
            # 移除客户端本地 AES 加密层 —— 服务端数字信封(RSA+AES)全权负责加密存储
            # 客户端 AES 密钥是本地生成的，跨用户无法同步，导致共享时 MAC check failed
            plaintext_sha256 = CRYPTO.calculate_hash(source_path)
            api = get_api_client()
            result = api.upload_file(source_path, safe_name)
            file_id = result.get("file_id") or result.get("id")
            server_sha256 = None
            if file_id is not None:
                try:
                    server_file = api.find_file(file_id)
                    server_sha256 = (server_file or {}).get("sha256")
                except (ApiError, NetworkError) as exc:
                    flash("上传成功，但暂时无法读取服务端文件列表校验哈希：{}".format(exc), "warning")
            if server_sha256 and server_sha256.lower() != plaintext_sha256.lower():
                raise ClientError("服务端记录的文件哈希与客户端明文不一致（可能被篡改）。")
            if file_id is not None:
                HISTORY_STORE.add_upload(
                    sess.username,
                    CONFIG.base_url,
                    file_id,
                    safe_name,
                    plaintext_sha256,
                )
            flash("上传成功，文件ID：{}".format(file_id if file_id is not None else "unknown"), "success")
    except ApiError as exc:
        redirect_response = _redirect_on_auth_error(exc)
        if redirect_response:
            return redirect_response
        flash(str(exc), "error")
    except (ClientError, NetworkError) as exc:
        flash(str(exc), "error")

    return redirect(url_for("dashboard"))


@app.route("/download/<int:file_id>")
@require_login
def download(file_id):
    sess = current_session()
    api = get_api_client()
    server_file = None
    try:
        server_file = api.find_file(file_id)
        workdir = tempfile.TemporaryDirectory(prefix="ztfs_dl_")
        filename = (
            (server_file or {}).get("original_name")
            or "download_{}.bin".format(file_id)
        )
        plain_path = Path(workdir.name) / filename
        # 移除客户端本地 AES 解密层 —— 服务端信封解密后已返回明文
        # 原来用客户端自己的 AES 密钥解别人加密的文件必然 MAC check failed
        api.download_file(file_id, plain_path)

        # SHA256 完整性校验：下载到的应该是明文，与服务端记录的明文哈希比对
        server_sha256 = (server_file or {}).get("sha256")
        if server_sha256:
            actual_plain_hash = CRYPTO.calculate_hash(plain_path)
            if actual_plain_hash.lower() != server_sha256.lower():
                workdir.cleanup()
                flash("下载文件的完整性校验失败（可能被篡改），已拒绝导出。", "error")
                return redirect(url_for("dashboard"))

        response = send_file(plain_path, as_attachment=True, download_name=filename)

        def _cleanup():
            workdir.cleanup()

        response.call_on_close(_cleanup)
        return response
    except ApiError as exc:
        redirect_response = _redirect_on_auth_error(exc)
        if redirect_response:
            return redirect_response
        flash(str(exc), "error")
    except (ClientError, NetworkError) as exc:
        flash(str(exc), "error")

    return redirect(url_for("dashboard"))


@app.route("/share", methods=["POST"])
@require_login
def share():
    sess = current_session()
    file_id_raw = request.form.get("file_id", "").strip()
    username = request.form.get("username", "").strip()
    expire_hours_raw = request.form.get("expire_hours", "24").strip()
    if not file_id_raw.isdigit():
        flash("文件ID必须是数字。", "error")
        return redirect(url_for("dashboard"))
    if not username:
        flash("接收用户名不能为空。", "error")
        return redirect(url_for("dashboard"))

    try:
        expire_hours = int(expire_hours_raw)
    except ValueError:
        flash("有效期小时数必须是数字。", "error")
        return redirect(url_for("dashboard"))

    api = get_api_client()
    try:
        result = api.create_share(int(file_id_raw), expire_hours=expire_hours, username=username)
        flash("{} 认证下载地址：{}".format(result.get("message", "共享成功"), result["url"]), "success")
    except ApiError as exc:
        redirect_response = _redirect_on_auth_error(exc)
        if redirect_response:
            return redirect_response
        flash(str(exc), "error")
    except NetworkError as exc:
        flash(str(exc), "error")

    return redirect(url_for("dashboard"))


@app.route("/security/enable-2fa", methods=["GET", "POST"])
@require_login
def enable_2fa():
    if request.method == "POST":
        password = request.form.get("password", "")
        if not password:
            flash("请输入当前登录密码。", "error")
            return render_template("enable_2fa.html", **common_context())
        api = get_api_client()
        with tempfile.NamedTemporaryFile(delete=False, suffix=".png") as tmp:
            qr_path = Path(tmp.name)
        try:
            api.enable_2fa(qr_path, password)
            qr_bytes = qr_path.read_bytes()
            qr_data = base64.b64encode(qr_bytes).decode("ascii")
            return render_template("enable_2fa.html", qr_data=qr_data, **common_context())
        except ApiError as exc:
            redirect_response = _redirect_on_auth_error(exc)
            if redirect_response:
                return redirect_response
            flash(str(exc), "error")
            return redirect(url_for("dashboard"))
        except NetworkError as exc:
            flash(str(exc), "error")
            return redirect(url_for("dashboard"))
        finally:
            try:
                qr_path.unlink(missing_ok=True)
            except OSError:
                pass

    return render_template("enable_2fa.html", **common_context())


@app.route("/security/disable-2fa", methods=["POST"])
@require_login
def disable_2fa():
    password = request.form.get("password", "")
    if not password:
        flash("请输入当前登录密码。", "error")
        return redirect(url_for("dashboard"))
    api = get_api_client()
    try:
        api.disable_2fa(password)
        flash("已关闭2FA。", "success")
    except ApiError as exc:
        redirect_response = _redirect_on_auth_error(exc)
        if redirect_response:
            return redirect_response
        flash(str(exc), "error")
    except NetworkError as exc:
        flash(str(exc), "error")
    return redirect(url_for("dashboard"))


@app.route("/delete/<int:file_id>", methods=["POST"])
@require_login
def delete_file(file_id):
    password = request.form.get("password", "")
    if not password:
        flash("请输入当前登录密码以确认删除。", "error")
        return redirect(url_for("dashboard"))
    api = get_api_client()
    try:
        api.delete_file(file_id, password)
        flash("文件已删除。", "success")
    except ApiError as exc:
        redirect_response = _redirect_on_auth_error(exc)
        if redirect_response:
            return redirect_response
        flash(str(exc), "error")
    except NetworkError as exc:
        flash(str(exc), "error")
    return redirect(url_for("dashboard"))


@app.route("/security/verify-2fa", methods=["GET", "POST"])
@require_login
def verify_2fa():
    if request.method == "POST":
        code = request.form.get("twofa_code", "").strip()
        if not code:
            flash("2FA动态验证码不能为空。", "error")
            return render_template("verify_2fa.html", **common_context())

        api = get_api_client()
        try:
            result = api.verify_2fa(code)
            token = result.get("token")
            if token:
                sess = current_session()
                refreshed = Session(
                    username=sess.username,
                    role=sess.role,
                    token=token,
                    base_url=CONFIG.base_url,
                    twofa_enabled=True,
                )
                _save_login(refreshed)

            qr_data = None
            try:
                import base64
                qr_bytes = api.get_current_2fa_qr_bytes()
                qr_data = base64.b64encode(qr_bytes).decode("ascii")
            except (ApiError, NetworkError):
                pass

            return render_template(
                "verify_2fa.html",
                verified=True,
                qr_data=qr_data,
                **common_context(),
            )
        except ApiError as exc:
            redirect_response = _redirect_on_auth_error(exc)
            if redirect_response:
                return redirect_response
            flash(str(exc), "error")
        except NetworkError as exc:
            flash(str(exc), "error")

    return render_template("verify_2fa.html", verified=False, qr_data=None, **common_context())


@app.route("/logout", methods=["POST"])
def logout():
    _clear_sessions()
    flash("已退出登录。", "info")
    return redirect(url_for("login"))


@app.route("/health")
def health():
    api = get_api_client(auth=False)
    try:
        return api.health()
    except Exception as exc:
        return {"status": "error", "msg": str(exc)}, 500


def pick_port(preferred=8088):
    env_port = os.environ.get("ZTFS_WEB_PORT")
    candidates = []
    if env_port:
        try:
            candidates.append(int(env_port))
        except ValueError:
            pass
    candidates.extend(range(preferred, preferred + 20))
    for port in candidates:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError("未找到可用端口")


def main():
    port = pick_port()
    print("Web client running at http://127.0.0.1:{}".format(port))
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False, threaded=True)


if __name__ == "__main__":
    main()