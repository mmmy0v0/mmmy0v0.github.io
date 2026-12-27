# -*- coding: utf-8 -*-
"""REST API client for the zero-trust file service."""

from __future__ import annotations
import urllib3

from pathlib import Path
from urllib.parse import urljoin

import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from exceptions import ApiError, NetworkError, NotLoggedInError, TwoFactorRequired



class ApiClient:
    def __init__(self, base_url, timeout_seconds=20, token=None):
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.token = token

    def set_token(self, token):
        self.token = token

    def health(self):
        return self._request("GET", "/api/health", auth=False)

    def login(self, username, password, twofa_code=None):
        payload = {"username": username, "password": password}
        if twofa_code:
            payload["twofa_code"] = twofa_code
        data = self._request("POST", "/api/login", json=payload, auth=False)
        token = data.get("jwt") or data.get("token") or data.get("access_token")
        if not token:
            raise ApiError("登录响应中没有JWT token", payload=data)
        return {
            "token": token,
            "role": data.get("role", ""),
            "twofa_enabled": bool(data.get("twofa_enabled", False)),
            "raw": data,
        }

    def get_profile(self):
        return self._request("GET", "/api/user/profile", auth=True)

    def get_current_2fa_qr_bytes(self):
        response = self._request_raw("GET", "/api/2fa/current-qr", auth=True)
        return response.content

    def register(self, username, email, password, role="guest"):
        return self._request(
            "POST",
            "/api/register",
            json={
                "username": username,
                "email": email,
                "password": password,
                "role": role,
            },
            auth=False,
        )

    def enable_2fa(self, destination_path, password):
        response = self._request_raw(
            "POST",
            "/api/enable-2fa",
            json={"password": password},
            auth=True,
        )
        destination = Path(destination_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(response.content)
        return destination

    def verify_2fa(self, twofa_code):
        data = self._request(
            "POST",
            "/api/verify-2fa",
            json={"twofa_code": twofa_code},
            auth=True,
        )
        token = data.get("jwt") or data.get("token") or data.get("access_token")
        if token:
            self.set_token(token)
        return {"token": token, "raw": data}

    def disable_2fa(self, password):
        return self._request(
            "POST",
            "/api/disable-2fa",
            json={"password": password},
            auth=True,
        )

    def delete_file(self, file_id, password):
        return self._request(
            "DELETE",
            "/api/file/{}".format(file_id),
            json={"password": password},
            auth=True,
        )

    def upload_file(self, encrypted_path, original_filename):
        path = Path(encrypted_path)
        with path.open("rb") as file_obj:
            files = {"file": (original_filename, file_obj, "application/octet-stream")}
            return self._request("POST", "/api/upload", files=files)

    def download_file(self, file_id, destination_path):
        response = self._request_raw("GET", "/api/download/{}".format(file_id), auth=True)
        dest = Path(destination_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(response.content)
        return dest

    def list_files(self):
        return _normalize_file_list(self._request("GET", "/api/files"))

    def find_file(self, file_id):
        for item in self.list_files():
            if isinstance(item, dict):
                current_id = item.get("file_id") or item.get("id")
                if str(current_id) == str(file_id):
                    return item
        return None

    def list_logs(self, limit=20):
        try:
            data = self._request("GET", "/api/logs")
        except ApiError as exc:
            if exc.status_code == 404:
                return []
            raise
        if isinstance(data, dict):
            value = data.get("data")
            if isinstance(value, list):
                return value
        return []

    def create_share(self, file_id, expire_hours=24, username=None):
        if not username:
            raise ApiError("模块A的共享接口必须填写接收用户名。")
        data = self._request(
            "POST",
            "/api/share/{}".format(file_id),
            json={"username": username, "expire_hours": expire_hours},
        )
        return {
            "message": data.get("msg") or data.get("message") or "共享成功",
            "url": "{}/api/download/{}".format(self.base_url, file_id),
            "public": False,
        }

    def _request(self, method, path, auth=True, **kwargs):
        response = self._request_raw(method, path, auth=auth, **kwargs)
        if not response.content:
            return {}
        try:
            return response.json()
        except ValueError as exc:
            raise ApiError(
                "服务端返回的不是JSON：{}".format(response.text[:120]),
                response.status_code,
            ) from exc

    def _request_raw(self, method, path, auth=True, **kwargs):
        if auth and not self.token:
            raise NotLoggedInError("请先登录。")

        headers = kwargs.pop("headers", {})
        if auth:
            headers["Authorization"] = "Bearer {}".format(self.token)

        url = urljoin(self.base_url + "/", path.lstrip("/"))
        try:
            response = requests.request(
                method,
                url,
                timeout=self.timeout_seconds,
                headers=headers,
                verify=False,
                **kwargs,
            )
        except requests.exceptions.Timeout as exc:
            raise NetworkError("请求超时，请检查服务端是否可用：{}".format(url)) from exc
        except requests.exceptions.ConnectionError as exc:
            raise NetworkError("无法连接服务端，请确认地址和端口：{}".format(url)) from exc
        except requests.exceptions.RequestException as exc:
            raise NetworkError("网络请求失败：{}".format(exc)) from exc

        if response.status_code >= 400:
            payload = _safe_json(response)
            message = payload.get("msg") or payload.get("message") or response.text[:160]
            if response.status_code == 402 and payload.get("need_2fa"):
                raise TwoFactorRequired(message or "需要2FA动态验证码", response.status_code, payload)
            raise ApiError(message or "API请求失败", response.status_code, payload)

        return response



def _safe_json(response):
    try:
        data = response.json()
        return data if isinstance(data, dict) else {"data": data}
    except ValueError:
        return {}



def _normalize_file_list(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        value = data.get("data")
        if isinstance(value, list):
            return value
    raise ApiError("文件列表响应格式不符合预期", payload=data)