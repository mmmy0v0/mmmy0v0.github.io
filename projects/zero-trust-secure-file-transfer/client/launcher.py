# -*- coding: utf-8 -*-
"""Executable launcher for the zero-trust Web client.

This entry point is intended for PyInstaller. It starts the Flask client
locally, opens the browser, and keeps a small control window for reopening or
stopping the client without showing a terminal window.
"""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import messagebox
import webbrowser

from werkzeug.serving import make_server

from main import app, pick_port


class LocalWebServer(threading.Thread):
    def __init__(self, host: str, port: int):
        super().__init__(daemon=True)
        self.host = host
        self.port = port
        self.server = make_server(host, port, app, threaded=True)
        self.url = f"http://{host}:{port}"

    def run(self) -> None:
        self.server.serve_forever()

    def stop(self) -> None:
        self.server.shutdown()


def open_site(url: str) -> None:
    webbrowser.open_new(url)


def main() -> None:
    host = "127.0.0.1"
    port = pick_port()
    server = LocalWebServer(host, port)
    server.start()

    root = tk.Tk()
    root.title("零信任文件客户端")
    root.geometry("430x190")
    root.resizable(False, False)

    url = server.url

    frame = tk.Frame(root, padx=22, pady=18)
    frame.pack(fill="both", expand=True)

    title = tk.Label(frame, text="零信任安全文件传输客户端", font=("Microsoft YaHei UI", 13, "bold"))
    title.pack(anchor="w")

    status = tk.Label(frame, text="客户端网站已启动，可在浏览器中使用。", font=("Microsoft YaHei UI", 10))
    status.pack(anchor="w", pady=(10, 4))

    url_var = tk.StringVar(value=url)
    url_entry = tk.Entry(frame, textvariable=url_var, state="readonly", font=("Consolas", 10), width=48)
    url_entry.pack(anchor="w", fill="x", pady=(0, 14))

    buttons = tk.Frame(frame)
    buttons.pack(anchor="e", fill="x")

    def copy_url() -> None:
        root.clipboard_clear()
        root.clipboard_append(url)
        messagebox.showinfo("已复制", "网站地址已复制到剪贴板。")

    def shutdown() -> None:
        try:
            server.stop()
        finally:
            root.destroy()

    tk.Button(buttons, text="打开网页", width=12, command=lambda: open_site(url)).pack(side="right", padx=(8, 0))
    tk.Button(buttons, text="复制地址", width=12, command=copy_url).pack(side="right", padx=(8, 0))
    tk.Button(buttons, text="退出客户端", width=12, command=shutdown).pack(side="right")

    root.protocol("WM_DELETE_WINDOW", shutdown)
    root.after(700, lambda: open_site(url))
    root.mainloop()


if __name__ == "__main__":
    main()