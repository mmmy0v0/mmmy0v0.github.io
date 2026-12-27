"""
TCP Connect 扫描（联调修复版）
=============================
与 A 原有 scanner/tcp_scanner.py 的差别只有一处，但很关键：

    原实现用 sock.connect_ex() 判断，Windows 下 setblocking(False) 之后
    connect_ex 会立即返回 10035 (WSAEWOULDBLOCK，连接还在进行中)，
    原代码把非 0 一律当"端口关闭"，导致明明开着 445 / 5000 也扫不出来。

    这里改为：非阻塞发起连接 -> select() 等待可写 -> getsockopt(SO_ERROR) 取真实结果。
    这样才能拿到和 netstat 一致的结果。

对外接口与 TcpScanner 完全一致（scan_port / scan_target / scan_targets），
main_online.py 直接用它替代。
"""

import concurrent.futures
import select
import socket
import time

# Windows 上连接进行中的返回码
_WSAEWOULDBLOCK = 10035


class TcpScanner:
    """TCP全连接扫描器（修正版）"""

    def __init__(self, timeout=1, thread_pool_size=50):
        self.timeout = timeout
        self.thread_pool_size = thread_pool_size

    def scan_port(self, target_ip, port):
        """扫描单个端口，返回端口号表示开放，None 表示关闭/被过滤"""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setblocking(False)
            err = sock.connect_ex((target_ip, port))

            if err == 0:
                # 局域网内可能同步成功
                return port
            if err not in (_WSAEWOULDBLOCK, 115, 10036):
                # 明确的拒绝/不可达
                return None

            # 连接进行中：等可写，再用 SO_ERROR 拿最终结果
            _, writable, _ = select.select([], [sock], [], self.timeout)
            if not writable:
                return None
            err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            return port if err == 0 else None
        except Exception:
            return None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def scan_target(self, target_ip, port_list=None, port_range=None):
        start_time = time.time()
        if port_list:
            ports = port_list
        elif port_range:
            ports = list(range(port_range[0], port_range[1] + 1))
        else:
            ports = list(range(1, 1025))

        open_ports = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.thread_pool_size) as executor:
            future_to_port = {
                executor.submit(self.scan_port, target_ip, port): port for port in ports
            }
            for future in concurrent.futures.as_completed(future_to_port):
                try:
                    result = future.result()
                except Exception:
                    result = None
                if result is not None:
                    open_ports.append(result)
                    print(f"  [TCP] {target_ip}:{result} -> 开放 [OK]")

        open_ports.sort()
        scan_time = (time.time() - start_time) * 1000
        print(f"  [TCP] {target_ip} 扫描完成: 开放 {len(open_ports)}/{len(ports)} 端口 ({scan_time:.0f}ms)")

        return {
            "target": target_ip,
            "method": "TCP",
            "total_ports_scanned": len(ports),
            "open_ports": open_ports,
            "open_count": len(open_ports),
            "scan_time_ms": round(scan_time, 2),
        }

    def scan_targets(self, target_list, port_list=None):
        return [self.scan_target(ip, port_list=port_list) for ip in target_list]
