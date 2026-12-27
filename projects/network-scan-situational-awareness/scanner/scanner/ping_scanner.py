"""
Ping（ICMP连通性）扫描模块
使用Scapy发送ICMP Echo Request包，检测目标是否存活
"""

import time
import platform
import subprocess


class PingScanner:
    """ICMP Ping扫描器 - 双模式兼容（优先Scapy，失败用系统ping命令）"""

    def __init__(self, timeout=2, retry=2):
        self.timeout = timeout
        self.retry = retry
        self._use_scapy = False
        self._init_scapy()

    def _init_scapy(self):
        """尝试加载Scapy，判断是否有权限用"""
        try:
            from scapy.all import sr1, IP, ICMP  # noqa: F401
            self._use_scapy = True
            print("[PingScanner] Scapy加载成功 (需要管理员权限才会真正发包)")
        except ImportError:
            self._use_scapy = False
            print("[PingScanner] Scapy未安装，将使用系统ping命令作为备选")

    def ping_single(self, target_ip):
        """
        对单个IP进行Ping检测
        :param target_ip: 目标IP地址
        :return: dict {
            "target": str,
            "alive": bool,
            "response_time_ms": float or None,
            "method": "PING"
        }
        """
        result = {
            "target": target_ip,
            "alive": False,
            "response_time_ms": None,
            "method": "PING"
        }

        # 优先尝试Scapy
        if self._use_scapy:
            r = self._ping_scapy(target_ip)
            if r is not None:
                return r

        # 降级到系统ping命令（兼容无管理员权限的情况）
        r = self._ping_system(target_ip)
        if r is not None:
            return r

        return result

    def _ping_scapy(self, target_ip):
        """使用Scapy进行Ping"""
        from scapy.all import sr1, IP, ICMP

        for attempt in range(self.retry):
            try:
                packet = IP(dst=target_ip) / ICMP()
                start_time = time.time()
                response = sr1(packet, timeout=self.timeout, verbose=0)
                elapsed = (time.time() - start_time) * 1000

                if response is not None and response.haslayer(ICMP):
                    return {
                        "target": target_ip,
                        "alive": True,
                        "response_time_ms": round(elapsed, 2),
                        "method": "PING"
                    }
            except Exception:
                continue

        return None

    def _ping_system(self, target_ip):
        """使用操作系统ping命令作为降级方案"""
        try:
            # Windows: ping -n 1 -w 超时毫秒
            # Linux/Mac: ping -c 1 -W 超时秒
            system = platform.system()
            if system == "Windows":
                timeout_ms = self.timeout * 1000
                cmd = ["ping", "-n", "1", "-w", str(timeout_ms), target_ip]
            else:
                cmd = ["ping", "-c", "1", "-W", str(self.timeout), target_ip]

            start_time = time.time()
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.timeout + 1
            )
            elapsed = (time.time() - start_time) * 1000

            if proc.returncode == 0:
                return {
                    "target": target_ip,
                    "alive": True,
                    "response_time_ms": round(elapsed, 2),
                    "method": "PING"
                }
        except Exception:
            pass

        return None

    def ping_targets(self, target_list):
        """批量Ping多个目标"""
        results = []
        for ip in target_list:
            print(f"  [PING] 正在检测 {ip} ...")
            result = self.ping_single(ip)
            results.append(result)
            status = "存活 [OK]" if result["alive"] else "离线 [X]"
            extra = f" (延迟 {result['response_time_ms']}ms)" if result['response_time_ms'] else ""
            print(f"  [PING] {ip} -> {status}{extra}")
        return results


if __name__ == "__main__":
    from config import SCAN_TARGETS, PING_TIMEOUT, PING_RETRY
    scanner = PingScanner(timeout=PING_TIMEOUT, retry=PING_RETRY)
    results = scanner.ping_targets(SCAN_TARGETS)
    print("\n=== Ping扫描结果 ===")
    for r in results:
        print(r)
