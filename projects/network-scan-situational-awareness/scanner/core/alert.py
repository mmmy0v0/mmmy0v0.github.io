"""
告警管理模块
根据扫描结果生成告警信息，分级判定风险等级
    - high（高风险）：大量开放端口、疑似攻击行为
    - medium（中风险）：正常扫描发现端口开放
    - low（低风险）：常规Ping连通
"""

import socket
from datetime import datetime


def get_local_ip():
    """获取本机在局域网中的真实 IP（而不是 127.0.0.1）"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


_LOCAL_IP = get_local_ip()


class AlertManager:
    """告警管理器 - 根据扫描结果判定风险等级"""

    def __init__(self, blacklist_conditions=None):
        self.blacklist_conditions = blacklist_conditions or {
            "high_open_port_count": 10,
            "syn_scan_port_threshold": 20,
            "port_scan_attack_count": 50,
        }
        self._scan_history = {}

    def _local_source_ip(self):
        """本机扫描探针的 IP"""
        return _LOCAL_IP

    def _generate_alert(self, source_ip, target_ip, alert_type, severity, details):
        """生成单条告警记录（严格按接口1格式）"""
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": source_ip,
            "target_ip": target_ip,
            "type": alert_type,
            "severity": severity,
            "details": details
        }

    def process_ping_result(self, scan_result):
        """处理Ping扫描结果 -> 生成告警"""
        alerts = []
        target = scan_result["target"]
        alive = scan_result["alive"]
        src = self._local_source_ip()

        if alive:
            alerts.append(self._generate_alert(
                source_ip=src,
                target_ip=target,
                alert_type="PING检测",
                severity="low",
                details=f"目标 {target} 在线，响应延迟 {scan_result['response_time_ms']}ms"
            ))
        else:
            alerts.append(self._generate_alert(
                source_ip=src,
                target_ip=target,
                alert_type="PING检测",
                severity="medium",
                details=f"目标 {target} 离线，Ping无响应"
            ))

        return alerts

    def process_portscan_result(self, scan_result, scanner_type="SYN"):
        """处理端口扫描结果 -> 生成告警 + 更新黑名单判定"""
        alerts = []
        target = scan_result["target"]
        open_count = scan_result["open_count"]
        open_ports = scan_result["open_ports"]

        if scan_result.get("skipped", False):
            return alerts

        if target not in self._scan_history:
            self._scan_history[target] = {"scan_count": 0, "max_open_ports": 0}
        self._scan_history[target]["scan_count"] += 1
        self._scan_history[target]["max_open_ports"] = max(
            self._scan_history[target]["max_open_ports"], open_count
        )

        threshold = self.blacklist_conditions["high_open_port_count"]
        src = self._local_source_ip()

        if open_count >= threshold:
            alerts.append(self._generate_alert(
                source_ip=src,
                target_ip=target,
                alert_type=f"{scanner_type}端口扫描",
                severity="high",
                details=f"{scanner_type}扫描发现 {target} 开放 {open_count} 个端口，疑似高暴露风险"
                        f"（开放端口: {open_ports[:10]}{'...' if len(open_ports) > 10 else ''}）"
            ))
        elif open_count > 0:
            alerts.append(self._generate_alert(
                source_ip=src,
                target_ip=target,
                alert_type=f"{scanner_type}端口扫描",
                severity="medium",
                details=f"{target} 开放 {open_count} 个端口（{open_ports}）"
            ))
        else:
            alerts.append(self._generate_alert(
                source_ip=src,
                target_ip=target,
                alert_type=f"{scanner_type}端口扫描",
                severity="low",
                details=f"{target} 所有端口关闭或被过滤"
            ))

        return alerts

    def is_blacklisted(self, target_ip):
        """根据历史记录判定是否进入黑名单"""
        if target_ip not in self._scan_history:
            return False, ""

        history = self._scan_history[target_ip]

        if history["max_open_ports"] >= self.blacklist_conditions["high_open_port_count"]:
            return True, "高频端口开放"

        if history["scan_count"] >= self.blacklist_conditions["port_scan_attack_count"]:
            return True, "频繁被扫描"

        return False, ""

    def get_attack_status(self, target_ip):
        """获取攻击状态（对应接口4）"""
        if target_ip in self._scan_history:
            history = self._scan_history[target_ip]
            if history["max_open_ports"] >= self.blacklist_conditions["high_open_port_count"]:
                return {
                    "is_under_attack": True,
                    "attack_source": "扫描探针检测",
                    "target": target_ip,
                    "attack_type": "端口扫描攻击",
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                }

        return {
            "is_under_attack": False,
            "attack_source": "",
            "target": target_ip,
            "attack_type": "",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }