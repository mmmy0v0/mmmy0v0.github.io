"""
同学A - 网络扫描探针 联调版入口
==============================
在 main.py 的基础上加了"上报"能力，扫描逻辑本身完全复用 A 原有模块，未改动。

流水线：
    Ping -> SYN -> TCP Connect -> 生成告警(Formatter) -> 上报同学B(POST /api/batch-alert)

用法示例：
    # 0) 默认：启动后待机，不扫描不上报（啥也不做）
    python main.py

    # 1) mock 模拟攻击（产生告警，打通 A→B→前端 链路）
    python main.py --mock --rounds 30 --interval 2

    # 2) 指定目标才扫描（本机 / 局域网，SYN 需要管理员权限）
    python main.py --target 127.0.0.1
    python main.py --target 192.168.1.1 --target 192.168.1.2

    # 3) 循环扫描 + 上报，模拟持续监测
    python main.py --target 127.0.0.1 --loop --interval 30

    # 4) 只扫描不上报，看本地 scan_output.json
    python main.py --target 127.0.0.1 --dry-run

参数说明：
    --target    扫描目标IP，可重复；必须显式指定才会扫描
    --ports     端口范围，如 1-1024 或 22,80,443；不写则用 COMMON_PORTS
    --mock      生成模拟告警并上报（联调第一阶段用）
    --rounds    mock 模式上报轮数
    --interval  每轮间隔秒数（mock） / 循环扫描间隔（--loop）
    --dry-run   不向上报，只打印
    --api-base  同学B的地址，默认 http://127.0.0.1:5000
"""

import argparse
import json
import os
import random
import sys
import time
from datetime import datetime

# 允许从任意目录运行本文件：把 A 目录加进 sys.path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import config  # noqa: E402
from config import (  # noqa: E402
    BLACKLIST_CONDITIONS, COMMON_PORTS, MONITOR_SEGMENTS, OUTPUT_FILE,
    PING_RETRY, PING_TIMEOUT, SYN_TIMEOUT, TCP_TIMEOUT, THREAD_POOL_SIZE,
)
from core import AlertManager, Formatter  # noqa: E402
from scanner import PingScanner, SynScanner, TcpScanner  # noqa: E402

try:
    import requests
except ImportError:
    requests = None

# 关键：本机开了系统代理（Clash / v2ray 等）时，requests 会把 127.0.0.1 的请求
# 也交给代理转发，导致 "后端不可达" 的假故障。这里显式绕过本地地址的代理。
for _k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
    os.environ.pop(_k, None)
os.environ["NO_PROXY"] = "127.0.0.1,localhost,::1"
os.environ["no_proxy"] = "127.0.0.1,localhost,::1"

DEFAULT_API_BASE = os.environ.get("ALERT_API_BASE", "http://127.0.0.1:5000")


# ============================================================
# 1. 上报模块
# ============================================================
class AlertReporter:
    """把 A 的告警数据提交给同学B的后端"""

    def __init__(self, api_base=DEFAULT_API_BASE, dry_run=False, timeout=5):
        self.api_base = api_base.rstrip("/")
        self.dry_run = dry_run
        self.timeout = timeout
        self.sent_total = 0
        self.fail_total = 0

    def _log(self, msg):
        print(f"  [REPORT] {msg}")

    def check_server(self):
        """启动前先探测后端是否在线，给出明确的失败原因而不是一堆异常栈"""
        if self.dry_run:
            self._log("dry-run 模式，跳过服务探测")
            return True
        if requests is None:
            self._log("未安装 requests，请执行: pip install requests")
            return False
        try:
            r = requests.get(f"{self.api_base}/api/health", timeout=self.timeout)
            info = r.json()
            self._log(f"后端在线 [OK] {self.api_base}  当前告警数={info.get('alert_count')}")
            return True
        except Exception as err:
            self._log(f"后端不可达 [X] {self.api_base}  原因: {err}")
            self._log("请先启动 backend\\app.py")
            return False

    def send_alerts(self, alerts, batch_size=200):
        """批量上报告警，自动把 A 的字段映射成 B 的接口字段"""
        if not alerts:
            self._log("本轮无告警，跳过上报")
            return 0
        payload = [self._to_api_alert(a) for a in alerts]
        if self.dry_run:
            self._log(f"dry-run: 本该上报 {len(payload)} 条")
            return len(payload)

        sent = 0
        for i in range(0, len(payload), batch_size):
            chunk = payload[i:i + batch_size]
            try:
                r = requests.post(
                    f"{self.api_base}/api/batch-alert",
                    json={"alerts": chunk},
                    timeout=self.timeout,
                )
                if r.status_code == 200:
                    sent += len(chunk)
                else:
                    self.fail_total += len(chunk)
                    self._log(f"上报失败 HTTP {r.status_code}: {r.text[:120]}")
            except Exception as err:
                self.fail_total += len(chunk)
                self._log(f"上报异常: {err}")
        self.sent_total += sent
        self._log(f"已上报 {sent} 条（累计 {self.sent_total} 条，失败 {self.fail_total} 条）")
        return sent

    @staticmethod
    def _to_api_alert(alert):
        """A 的告警字段 -> B 的接口字段；端口从 details 里提取"""
        target_ip = alert.get("target_ip") or alert.get("dst_ip") or ""
        return {
            "time": alert.get("timestamp") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": alert.get("source_ip") or alert.get("src_ip") or "扫描探针",
            "dst_ip": target_ip,
            "dst_port": alert.get("dst_port") or alert.get("port"),
            "attack_type": alert.get("type") or alert.get("attack_type"),
            "level": alert.get("severity") or alert.get("level"),
            "description": alert.get("details") or alert.get("description") or "",
            "source": "scan-probe-A",
        }


# ============================================================
# 2. 真实扫描流程（复用 A 原有模块）
# ============================================================
def build_scanners():
    return (
        PingScanner(timeout=PING_TIMEOUT, retry=PING_RETRY),
        SynScanner(timeout=SYN_TIMEOUT),
        TcpScanner(timeout=TCP_TIMEOUT, thread_pool_size=THREAD_POOL_SIZE),
        AlertManager(blacklist_conditions=BLACKLIST_CONDITIONS),
    )


def run_full_scan(targets, ports, reporter):
    """执行一次完整扫描 -> 生成告警 -> 上报"""
    start_time = time.time()
    print("=" * 62)
    print(f" 网络扫描探针启动 [{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}]")
    print(f" 目标: {targets}")
    print(f" 端口: {len(ports)} 个")
    print("=" * 62)

    ping_scanner, syn_scanner, tcp_scanner, alert_manager = build_scanners()

    print("\n[1/3] Ping连通性检测...")
    ping_results = ping_scanner.ping_targets(targets)

    print("\n[2/3] SYN隐蔽端口扫描...")
    syn_results = syn_scanner.scan_targets(targets, port_list=ports)

    print("\n[3/3] TCP Connect全连接扫描...")
    tcp_results = tcp_scanner.scan_targets(targets, port_list=ports)

    primary_target = targets[0] if targets else "127.0.0.1"
    output_data = Formatter.format_all_output(
        ping_results=ping_results,
        syn_results=syn_results,
        tcp_results=tcp_results,
        alert_manager=alert_manager,
        monitor_segments=MONITOR_SEGMENTS,
        primary_target=primary_target,
    )

    # 本地留档，方便对比"本地生成"与"后端收到"的数据是否一致
    output_path = os.path.join(BASE_DIR, OUTPUT_FILE)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, ensure_ascii=False, indent=2)

    interfaces = output_data["interfaces"]
    alerts = attach_ports(interfaces["interface_1_alert_log"]["data"], tcp_results, syn_results)

    high = sum(1 for a in alerts if a["severity"] == "high")
    medium = sum(1 for a in alerts if a["severity"] == "medium")
    low = sum(1 for a in alerts if a["severity"] == "low")
    print(f"\n 告警统计: 高危={high} | 中危={medium} | 低危={low}")
    print(f" 结果已保存: {output_path}")

    # 上报同学B
    print("\n[4/4] 上报告警到后端...")
    reporter.send_alerts(alerts)

    print(f"\n{'=' * 62}")
    print(f" 本轮完成，耗时 {time.time() - start_time:.1f} 秒")
    print(f"{'=' * 62}\n")
    return output_data


def attach_ports(alerts, tcp_results, syn_results):
    """
    A 的告警里没有独立端口字段（端口写在 details 里）。
    这里按目标IP把开放端口补成独立告警，便于 B 统计"被探测端口分布"，大屏饼图才有真实数据。
    所有告警都带上至少一个 dst_port，避免后端 fallback 到用 IP 冒充端口。
    """
    port_map = {}
    for r in list(tcp_results) + list(syn_results):
        if r.get("skipped"):
            continue
        if r.get("open_ports"):
            port_map.setdefault(r["target"], set()).update(r["open_ports"])

    expanded = []
    for a in alerts:
        target = a.get("target_ip")
        ports = sorted(port_map.get(target, []))
        base_item = dict(a)
        if ports:
            base_item["dst_port"] = ports[0]
        expanded.append(base_item)
        if ports and "端口" in a.get("type", "") and len(ports) > 1:
            for p in ports[1:]:
                item = dict(a)
                item["dst_port"] = p
                expanded.append(item)
    return expanded


# ============================================================
# 3. Mock 模式：先打通链路
# ============================================================
MOCK_TYPES = [
    ("SYN半开扫描", "high", [22, 80, 445, 3306, 3389, 6379, 8080]),
    ("TCP全连接扫描", "medium", [21, 23, 80, 143, 993, 5432]),
    ("ICMP洪水", "high", [0]),
    ("端口探测", "low", [80, 443, 8080]),
    ("暴力破解尝试", "high", [22, 3389, 3306]),
    ("Web目录扫描", "medium", [80, 443, 8443]),
    ("DNS查询异常", "low", [53]),
]


def run_mock(reporter, rounds=30, interval=2.0, server_ip="172.20.10.1"):
    """生成拟真告警，按轮上报。前端不做 mock，只认后端数据，这样链路是真的通的"""
    attackers = ["10.0.0.%d" % n for n in random.sample(range(2, 60), 5)]
    attackers += ["192.168.1.%d" % random.randint(20, 200), "172.20.10.9"]

    frequencies = [3, 3, 2, 2, 2, 1, 1]

    print("=" * 62)
    print(f" Mock 模式：{rounds} 轮 × 每轮多攻击源，间隔 {interval}s")
    print(f" 攻击目标: {server_ip}")
    print("=" * 62)

    if not reporter.check_server():
        return

    total = 0
    for i in range(1, rounds + 1):
        batch = []
        for src_ip, freq in zip(attackers, frequencies):
            num = random.randint(1, freq + 1)
            for _ in range(num):
                atk_type, level, ports = random.choice(MOCK_TYPES)
                port = random.choice(ports)
                batch.append({
                    "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "src_ip": src_ip,
                    "dst_ip": server_ip,
                    "dst_port": port,
                    "attack_type": atk_type,
                    "level": level,
                    "description": f"{src_ip} 对 {server_ip} 发起 {atk_type}，命中端口 {port}",
                    "source": "mock",
                })
        sent = reporter.send_alerts(batch)
        total += sent
        print(f"  [MOCK] 第 {i}/{rounds} 轮 -> {sent} 条")
        if i < rounds:
            time.sleep(interval)

    print(f"\n{'=' * 62}")
    print(f" Mock 完成，共上报 {total} 条。现在打开 index.html 看大屏。")
    print(f"{'=' * 62}")


# ============================================================
# 4. 入口
# ============================================================
def parse_ports(text):
    if not text:
        return COMMON_PORTS
    ports = []
    for part in str(text).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.extend(range(int(a), int(b) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def main():
    parser = argparse.ArgumentParser(description="网络扫描探针 - 联调版")
    parser.add_argument("--target", action="append", help="扫描目标IP，可重复指定")
    parser.add_argument("--ports", help="端口，如 1-1024 或 22,80,443")
    parser.add_argument("--mock", action="store_true", help="mock 模式，生成模拟告警并上报")
    parser.add_argument("--rounds", type=int, default=30, help="mock 轮数")
    parser.add_argument("--interval", type=float, default=2.0, help="间隔秒数")
    parser.add_argument("--loop", action="store_true", help="循环扫描（需要配合 --target）")
    parser.add_argument("--dry-run", action="store_true", help="只扫描不上报")
    parser.add_argument("--api-base", default=DEFAULT_API_BASE, help="后端地址")
    parser.add_argument("--server-ip", default="172.20.10.1", help="mock 模式的目标服务器IP")
    args = parser.parse_args()

    reporter = AlertReporter(api_base=args.api_base, dry_run=args.dry_run)

    if args.mock:
        run_mock(reporter, rounds=args.rounds, interval=args.interval, server_ip=args.server_ip)
        return

    if not args.target and not args.loop:
        print()
        print("=" * 62)
        print("  网络扫描探针 · 待机中")
        print("  当前未指定扫描目标，不产生任何告警")
        print("=" * 62)
        print()
        print("  想产生数据，请选择：")
        print("    python main.py --mock                # 模拟攻击上报")
        print("    python main.py --target 127.0.0.1    # 真实扫描本机")
        print("    python main.py --target 127.0.0.1 --loop  # 循环扫描")
        print()
        print("  Ctrl+C 退出")
        print()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n已停止")
        return

    targets = args.target
    ports = parse_ports(args.ports)

    if not reporter.check_server():
        print("\n[提示] 后端没起来也可以继续扫描（结果会存 scan_output.json），但不会上报。")
        if not args.dry_run:
            input("按回车继续扫描，或 Ctrl+C 退出...")

    if args.loop:
        print(f"循环扫描模式，每 {args.interval} 秒一次，Ctrl+C 停止")
        try:
            while True:
                run_full_scan(targets, ports, reporter)
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\n已停止")
    else:
        run_full_scan(targets, ports, reporter)


if __name__ == "__main__":
    main()