"""
数据格式化模块
把扫描结果转成统一的JSON格式，严格匹配接口规范！
    - 接口1：告警日志格式
    - 接口2：统计图表数据格式
    - 接口3：名单列表格式
    - 接口4：攻击状态格式
"""

from datetime import datetime
from collections import defaultdict


class Formatter:
    """将扫描数据格式化为统一接口的JSON"""

    # ============ 接口1：告警日志 ============
    @staticmethod
    def format_alert_log(all_alerts):
        """接口1：获取实时告警日志（前端动态显示用）"""
        return {
            "status": "success",
            "data": all_alerts if all_alerts else []
        }

    # ============ 接口2：统计图表 ============
    @staticmethod
    def format_statistics(ping_results, syn_results, tcp_results, alerts):
        """接口2：获取统计图表数据（柱状图+饼图用）"""
        protocol_distribution = {"SYN": 0, "TCP": 0, "PING": 0}
        for r in ping_results:
            protocol_distribution["PING"] += 1
        for r in syn_results:
            protocol_distribution["SYN"] += 1
        for r in tcp_results:
            protocol_distribution["TCP"] += 1

        risk_levels = {"high": 0, "medium": 0, "low": 0}
        for alert in alerts:
            sev = alert.get("severity", "low")
            if sev in risk_levels:
                risk_levels[sev] += 1

        target_counter = defaultdict(int)
        for r in ping_results:
            target_counter[r["target"]] += 1
        for r in syn_results:
            target_counter[r["target"]] += 1
        for r in tcp_results:
            target_counter[r["target"]] += 1

        top_targets = [
            {"ip": ip, "count": count}
            for ip, count in sorted(target_counter.items(), key=lambda x: -x[1])[:10]
        ]

        total_scans = sum(protocol_distribution.values())

        return {
            "status": "success",
            "data": {
                "total_scans": total_scans,
                "protocol_distribution": protocol_distribution,
                "risk_levels": risk_levels,
                "top_targets": top_targets
            }
        }

    # ============ 接口3：名单列表 ============
    @staticmethod
    def format_blacklist(alert_manager, target_list, monitor_segments):
        """接口3：获取名单列表（流入靠右的黑名单面板用）"""
        blacklist = []
        for ip in target_list:
            is_bl, reason = alert_manager.is_blacklisted(ip)
            if is_bl:
                blacklist.append({"ip": ip, "reason": reason})

        return {
            "status": "success",
            "blacklist": blacklist,
            "monitor_ips": monitor_segments
        }

    # ============ 接口4：攻击状态 ============
    @staticmethod
    def format_attack_status(alert_manager, target_ip):
        """接口4：大屏外圈的攻击状态（前端轮询用）"""
        return alert_manager.get_attack_status(target_ip)

    # ============ 汇总输出 ============
    @staticmethod
    def format_all_output(
        ping_results, syn_results, tcp_results,
        alert_manager, monitor_segments,
        primary_target
    ):
        """一次性生成所有接口的完整数据"""
        all_alerts = []
        for r in ping_results:
            all_alerts.extend(alert_manager.process_ping_result(r))
        for r in syn_results:
            all_alerts.extend(alert_manager.process_portscan_result(r, "SYN"))
        for r in tcp_results:
            all_alerts.extend(alert_manager.process_portscan_result(r, "TCP"))

        target_list = (
            [r["target"] for r in ping_results] +
            [r["target"] for r in syn_results] +
            [r["target"] for r in tcp_results]
        )
        target_list = list(set(target_list))

        return {
            "generate_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "scan_source": "网络扫描探针 - 同学A",
            "interfaces": {
                "interface_1_alert_log": Formatter.format_alert_log(all_alerts),
                "interface_2_statistics": Formatter.format_statistics(
                    ping_results, syn_results, tcp_results, all_alerts
                ),
                "interface_3_blacklist": Formatter.format_blacklist(
                    alert_manager, target_list, monitor_segments
                ),
                "interface_4_attack_status": Formatter.format_attack_status(
                    alert_manager, primary_target
                )
            }
        }