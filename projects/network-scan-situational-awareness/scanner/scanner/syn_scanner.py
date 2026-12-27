"""
SYN隐蔽端口扫描模块（半开扫描）
使用Scapy发送SYN包，不完成三次握手，隐蔽性强
    - 收到 SYN+ACK -> 端口开放
    - 收到 RST     -> 端口关闭

注意：Windows下Scapy的SYN扫描需要管理员权限，否则会抛异常。
      无权限时本模块会降级到打印提示，实际扫描由TCP Connect模块完成。
"""

import time
import threading


class SynScanner:
    """SYN半开端口扫描器"""

    def __init__(self, timeout=1):
        self.timeout = timeout
        self._open_ports = {}
        self._lock = threading.Lock()
        self._use_scapy = False
        self._init_scapy()

    def _init_scapy(self):
        try:
            from scapy.all import sr1, IP, TCP  # noqa: F401
            self._use_scapy = True
            print("[SynScanner] Scapy加载成功 (SYN扫描需要管理员权限)")
        except ImportError:
            self._use_scapy = False
            print("[SynScanner] Scapy未安装，SYN扫描将被跳过")

    def scan_port(self, target_ip, port):
        """扫描单个端口"""
        from scapy.all import sr1, IP, TCP

        try:
            packet = IP(dst=target_ip) / TCP(dport=port, flags="S")
            response = sr1(packet, timeout=self.timeout, verbose=0)

            if response is not None and response.haslayer(TCP):
                flags = response.getlayer(TCP).flags
                if flags == "SA":
                    return port
        except Exception:
            pass

        return None

    def scan_target(self, target_ip, port_list=None, port_range=None):
        """对单个目标进行SYN扫描"""
        start_time = time.time()

        if port_list:
            ports = port_list
        elif port_range:
            ports = list(range(port_range[0], port_range[1] + 1))
        else:
            ports = list(range(1, 1025))

        open_ports = []

        if not self._use_scapy:
            # 没有Scapy，直接返回空结果
            print(f"  [SYN] 跳过 {target_ip} (Scapy不可用)")
            scan_time = (time.time() - start_time) * 1000
            return {
                "target": target_ip,
                "method": "SYN",
                "total_ports_scanned": len(ports),
                "open_ports": [],
                "open_count": 0,
                "scan_time_ms": round(scan_time, 2),
                "skipped": True
            }

        for port in ports:
            result = self.scan_port(target_ip, port)
            if result is not None:
                open_ports.append(result)
                print(f"  [SYN] {target_ip}:{port} -> 开放 [OK]")

        scan_time = (time.time() - start_time) * 1000

        with self._lock:
            self._open_ports[target_ip] = open_ports

        print(f"  [SYN] {target_ip} 扫描完成: 开放 {len(open_ports)}/{len(ports)} 端口 ({scan_time:.0f}ms)")

        return {
            "target": target_ip,
            "method": "SYN",
            "total_ports_scanned": len(ports),
            "open_ports": open_ports,
            "open_count": len(open_ports),
            "scan_time_ms": round(scan_time, 2)
        }

    def scan_targets(self, target_list, port_list=None):
        """批量扫描多个目标"""
        results = []
        for ip in target_list:
            result = self.scan_target(ip, port_list=port_list)
            results.append(result)
        return results


if __name__ == "__main__":
    from config import SCAN_TARGETS, COMMON_PORTS, SYN_TIMEOUT
    scanner = SynScanner(timeout=SYN_TIMEOUT)
    results = scanner.scan_targets(SCAN_TARGETS, port_list=COMMON_PORTS)
    print("\n=== SYN扫描结果 ===")
    for r in results:
        print(r)
