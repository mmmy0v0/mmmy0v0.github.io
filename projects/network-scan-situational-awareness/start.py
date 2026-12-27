"""
一键启动（演示增强版）
=====================
一把梭：后端 → 大屏 → 假业务端口 → 真实扫描本机 → 后台持续攻击 → 开浏览器

用法：
    python start.py                 # 全链路自动演示
    python start.py --keep-data     # 保留上次数据库
    python start.py --no-browser    # 不自动开浏览器
    python start.py --no-restart    # 端口被占直接退出，不杀旧实例

关闭本窗口 = 停掉全部服务（包括假业务端口）
"""

import argparse
import atexit
import functools
import hashlib
import http.server
import os
import socket
import socketserver
import subprocess
import sys
import threading
import time
import webbrowser
from datetime import datetime

print = functools.partial(print, flush=True)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = BASE_DIR
PAGE_FILE = os.path.join(ROOT, "frontend", "index.html")
sys.path.insert(0, os.path.join(BASE_DIR, "backend"))
sys.path.insert(0, os.path.join(BASE_DIR, "scanner"))

for _k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
    os.environ.pop(_k, None)
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost,::1"

import requests  # noqa: E402
import app as backend_app  # noqa: E402
from main import AlertReporter, run_mock, run_full_scan  # noqa: E402

LINE = "=" * 64
FAKE_PORTS = [8080, 3306, 6379, 27017]
_fake_procs = []


# --------------------------------------------------------------------------
# 端口 / 旧实例处理
# --------------------------------------------------------------------------
def port_busy(port):
    """用 netstat 判断端口是否被占用（Windows 上 socket.connect_ex 会卡）"""
    try:
        out = subprocess.run(
            ["netstat", "-ano", "-p", "tcp"],
            capture_output=True, text=True, errors="ignore", timeout=5,
        ).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
                if parts[1].endswith(":%d" % port):
                    return True
        return False
    except Exception:
        return False


def pids_on_port(port):
    pids = set()
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "tcp"],
                             capture_output=True, text=True,
                             errors="ignore", timeout=8).stdout
    except Exception:
        return pids
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
            if parts[1].endswith(":%d" % port):
                pids.add(parts[4])
    return pids


def proc_image_name(pid):
    try:
        out = subprocess.run(["tasklist", "/FI", "PID eq %s" % pid, "/FO", "CSV", "/NH"],
                             capture_output=True, text=True,
                             errors="ignore", timeout=8).stdout.strip()
        if not out or out.startswith("INFO") or out.startswith("信息"):
            return ""
        return out.split(",")[0].strip('"').lower()
    except Exception:
        return ""


def kill_pid(pid):
    try:
        r = subprocess.run(["taskkill", "/PID", str(pid), "/F", "/T"],
                           capture_output=True, text=True, errors="ignore", timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def reclaim_port(port, allow_restart):
    if not port_busy(port):
        return True
    if not allow_restart:
        return False
    pids = pids_on_port(port)
    if not pids:
        print(f"      ! 端口 {port} 被占用，但没能定位到进程")
        return False
    for pid in sorted(pids):
        name = proc_image_name(pid)
        if "python" not in name:
            print(f"      ! 端口 {port} 被 {name or '未知程序'}(PID {pid}) 占用，不是本项目进程，不敢乱杀。")
            return False
        print(f"      发现上次遗留的实例 PID {pid}（{name}），正在结束…")
        if not kill_pid(pid):
            print(f"      ! 结束 PID {pid} 失败")
            return False
    for _ in range(20):
        if not port_busy(port):
            return True
        time.sleep(0.2)
    return not port_busy(port)


# --------------------------------------------------------------------------
# 静态服务
# --------------------------------------------------------------------------
class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=ROOT, **kw)

    def log_message(self, *a):
        pass

    def translate_path(self, path):
        clean = path.split("?", 1)[0].split("#", 1)[0]
        if clean in ("/", "/index.html", "/dashboard", "/dashboard.html"):
            return PAGE_FILE
        return super().translate_path(path)

    def send_head(self):
        for h in ("If-Modified-Since", "If-None-Match", "If-Range"):
            if h in self.headers:
                del self.headers[h]
        return super().send_head()

    def end_headers(self):
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        super().end_headers()


def serve_api(api_port):
    import logging
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    backend_app.app.run(host="127.0.0.1", port=api_port, debug=False,
                        use_reloader=False, threaded=True)


def serve_web(web_port):
    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.TCPServer(("127.0.0.1", web_port), QuietHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def wait_api(api_base, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = requests.get(f"{api_base}/api/health", timeout=1)
            if r.status_code == 200:
                return r.json()
        except Exception:
            time.sleep(0.3)
    return None


def page_build():
    if not os.path.exists(PAGE_FILE):
        return "missing", 0, "-"
    with open(PAGE_FILE, "rb") as f:
        raw = f.read()
    return (hashlib.md5(raw).hexdigest()[:8], len(raw),
            datetime.fromtimestamp(os.path.getmtime(PAGE_FILE)).strftime("%Y-%m-%d %H:%M:%S"))


# --------------------------------------------------------------------------
# 假业务端口 + 真实扫描 + 后台攻击
# --------------------------------------------------------------------------
def start_fake_services():
    global _fake_procs
    print(f"      启动 {len(FAKE_PORTS)} 个模拟业务端口...")
    _fake_procs = []
    for port in FAKE_PORTS:
        try:
            proc = subprocess.Popen(
                [sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            _fake_procs.append((port, proc))
        except Exception as e:
            print(f"        ! 端口 {port} 启动失败: {e}")
    time.sleep(1)
    print(f"      [OK] {len(_fake_procs)} 个假业务端口就绪: {[p for p, _ in _fake_procs]}")


def kill_fake_services():
    for port, proc in _fake_procs:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    if _fake_procs:
        print(f"      已停止 {len(_fake_procs)} 个假业务服务")


def scan_local_once(api_base):
    reporter = AlertReporter(api_base=api_base)
    print(f"      真实扫描 127.0.0.1（扫假业务端口）...")
    try:
        ports_to_scan = sorted(set(FAKE_PORTS + [22, 23, 80, 443, 445, 3389, 53]))
        run_full_scan(targets=["127.0.0.1"], ports=ports_to_scan, reporter=reporter)
        print(f"      [OK] 真实扫描完成，告警已上报大屏")
        return True
    except Exception as e:
        print(f"      ! 真实扫描异常: {e}")
        # 降级兜底：灌一批预设告警，保证大屏不空
        return seed_demo_fallback(api_base)


def run_attack_forever(api_base):
    reporter = AlertReporter(api_base=api_base)
    try:
        run_mock(reporter, rounds=999, interval=2.0, server_ip="127.0.0.1")
    except Exception as e:
        print(f"      ! 后台攻击线程退出: {e}")


def seed_demo_fallback(api_base):
    rep = AlertReporter(api_base=api_base)
    reps_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    specs = [
        ("10.0.0.56", 80, "Web目录扫描", "medium"),
        ("10.0.0.56", 443, "Web目录扫描", "medium"),
        ("10.0.0.56", 445, "SYN半开扫描", "high"),
        ("10.0.0.4", 22, "暴力破解尝试", "high"),
        ("10.0.0.4", 3389, "暴力破解尝试", "high"),
        ("10.0.0.35", 3306, "SYN半开扫描", "high"),
        ("10.0.0.27", 6379, "端口探测", "low"),
        ("172.20.10.9", 53, "DNS查询异常", "low"),
    ]
    rows = [AlertReporter._to_api_alert({
        "timestamp": reps_date,
        "source_ip": src,
        "target_ip": "172.20.10.1",
        "type": atype,
        "severity": lv,
        "details": f"[演示数据] {src} 对 172.20.10.1 发起 {atype}，命中端口 {port}",
        "dst_port": port,
    }) for src, port, atype, lv in specs]
    n = rep.send_alerts(rows)
    print(f"      [OK] 已灌降级演示数据 {n} 条")
    return n


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="一键启动联调环境（自动演示版）")
    parser.add_argument("--api-port", type=int, default=5000)
    parser.add_argument("--web-port", type=int, default=8000)
    parser.add_argument("--keep-data", action="store_true", help="保留上次的数据不清空")
    parser.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    parser.add_argument("--no-restart", action="store_true",
                        help="端口被占用时直接退出，不去结束旧实例")
    args = parser.parse_args()

    build, build_size, build_time = page_build()

    print(LINE)
    print("  网络扫描监测与态势感知系统 · 一键启动")
    print(LINE)
    print(f"  项目目录： {ROOT}")
    print(f"  数据库：   {backend_app.DB_NAME}")
    print(f"  启动时间： {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  页面文件： frontend/index.html")
    print(f"  页面版本： {build}  （{build_size} 字节，改于 {build_time}）")
    print(LINE + "\n")

    if not os.path.exists(PAGE_FILE):
        print(f"[X] 找不到页面文件：{PAGE_FILE}")
        return 1

    atexit.register(kill_fake_services)
    allow_restart = not args.no_restart

    # -------- 0. 清端口 --------
    print(f"[0/6] 检查端口 {args.api_port} / {args.web_port}")
    for p in (args.api_port, args.web_port):
        if not reclaim_port(p, allow_restart):
            print(f"[X] 端口 {p} 不可用，已中止。")
            return 1
    print("      [OK] 端口空闲")

    # -------- 1. 后端 --------
    print(f"[1/6] 启动后端  http://127.0.0.1:{args.api_port}")
    backend_app.init_database()
    threading.Thread(target=serve_api, args=(args.api_port,), daemon=True).start()

    api_base = f"http://127.0.0.1:{args.api_port}"
    info = wait_api(api_base)
    if not info:
        print("[X] 后端启动失败")
        return 1
    print(f"      [OK] 就绪")

    # -------- 2. 静态服务 --------
    print(f"[2/6] 启动大屏服务  http://127.0.0.1:{args.web_port}")
    serve_web(args.web_port)
    print("      [OK] 就绪（已关闭缓存）")

    # -------- 3. 清旧数据 --------
    print(f"[3/6] 清旧数据")
    if args.keep_data:
        print("      [OK] 保留上次数据")
    else:
        backend_app.reset_database()
        print("      [OK] 数据库已清空")

    # -------- 4. 假端口 --------
    print(f"[4/5] 启动模拟业务服务")
    start_fake_services()

    # -------- 5. 开浏览器 --------
    page_url = f"http://127.0.0.1:{args.web_port}/frontend/index.html?v={build}"
    print("[5/5] 打开浏览器")
    if args.no_browser:
        print(f"      请手动访问：{page_url}")
    else:
        try:
            webbrowser.open(page_url)
            print(f"      [OK] 已打开 {page_url}")
        except Exception:
            print(f"      请手动访问：{page_url}")

    print("\n" + LINE)
    print("  全部就绪！当前无数据，等待扫描触发告警")
    print(LINE)
    print(f"  大屏页面：  http://127.0.0.1:{args.web_port}/")
    print(f"  页面版本：  {build}")
    print(f"  后端接口：  {api_base}/api/dashboard")
    print(f"  模拟业务端口：{FAKE_PORTS}")
    print()
    print("  ✅ 已自动完成：后端 + 大屏 + 模拟业务服务 启动")
    print()
    print("  🎯 现在打开另一个终端，执行以下命令来造数据：")
    print()
    print("     cd scanner")
    print("     python main.py --mock --rounds 30 --interval 2")
    print("     python main.py --target 127.0.0.1")
    print()
    print("  👉 大屏将瞬间涌入告警，实时展示攻击态势！")
    print("  想停全部：本窗口按 Ctrl+C")
    print(LINE + "\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n已停止。")
    return 0


if __name__ == "__main__":
    sys.exit(main())