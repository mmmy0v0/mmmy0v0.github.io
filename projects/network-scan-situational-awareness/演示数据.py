# -*- coding: utf-8 -*-
"""
演示数据准备脚本（录屏前执行）
==============================
作用：向本地告警库写入一批"攻击源来自公网"的告警，使大屏的
      「攻击源 IP 排行 TOP10」在鼠标悬停时能显示真实归属地
      （归属地由后端调用 ip-api 实时解析，内网地址不会显示归属地）。

使用顺序：
    1) python start.py --no-browser        # 先启动后端与大屏（会清库）
    2) python 演示数据.py                   # 再灌演示数据
    3) 浏览器打开 http://127.0.0.1:8000/   # 启动系统进入大屏

说明：本脚本只写 SQLite，不改动项目代码；重复执行会覆盖上一次的演示数据。
"""

import math
import os
import random
import sqlite3
from datetime import datetime, timedelta

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "backend", "alert_database.db")

# 攻击源：IP -> (权重, 该 IP 的主要攻击类型)
ATTACKERS = {
    "45.155.205.233": (9.0, "SYN半开扫描"),      # 俄罗斯联邦 · 圣彼得堡
    "89.248.165.74": (7.5, "TCP全连接扫描"),      # 荷兰 · 阿姆斯特丹
    "185.220.101.34": (6.2, "暴力破解尝试"),      # 德国 · 哈弗尔河畔勃兰登堡
    "103.75.190.14": (5.0, "Web目录扫描"),        # 马来西亚 · 吉隆坡
    "5.188.206.138": (4.0, "端口探测"),           # 美国 · 戈尔登
    "80.94.95.5": (3.2, "ICMP洪水"),             # 匈牙利 · 布达佩斯
    "141.98.10.181": (2.4, "SYN半开扫描"),        # 立陶宛 · 考那斯
    "218.92.0.107": (1.6, "端口探测"),            # 中国 · 南京
    "10.0.0.56": (1.2, "端口探测"),               # 内网（不显示归属地，用作对照）
    "10.0.0.4": (0.8, "Web目录扫描"),             # 内网
}

PORTS = {
    "SYN半开扫描": ([22, 445, 3306, 3389, 6379], "high"),
    "TCP全连接扫描": ([21, 80, 143, 8080], "medium"),
    "暴力破解尝试": ([22, 3389, 3306], "high"),
    "Web目录扫描": ([80, 443, 8443], "medium"),
    "端口探测": ([80, 443, 8080], "low"),
    "ICMP洪水": ([0], "high"),
}

TARGET = "172.19.2.63"


def main():
    if not os.path.exists(DB):
        print("找不到数据库：", DB)
        print("请先执行  python start.py --no-browser  启动一次后端")
        return

    random.seed(20261205)
    now = datetime.now()
    rows = []
    for h in range(24, -1, -1):
        base = now - timedelta(hours=h)
        phase = math.sin((h + 2) / 24 * 2 * math.pi * 2) * 0.5 + 0.5
        weight = 0.25 + 0.95 * phase
        for ip, (freq, main_type) in ATTACKERS.items():
            n = max(1, int(round(freq * weight * random.uniform(0.7, 1.3))))
            for _ in range(n):
                atype = main_type if random.random() < 0.62 else random.choice(list(PORTS))
                port_list, level = PORTS[atype]
                port = random.choice(port_list)
                t = base + timedelta(minutes=random.randint(0, 58), seconds=random.randint(0, 59))
                if t > now:
                    continue
                rows.append((
                    t.strftime("%Y-%m-%d %H:%M:%S"), ip, TARGET, port, atype, level,
                    f"{ip} 对 {TARGET} 发起 {atype}，命中端口 {port}", "scan-probe-A",
                ))

    rows.sort(key=lambda r: r[0])
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("DELETE FROM alert_log")
    cur.execute("DELETE FROM blacklist")
    cur.executemany(
        "INSERT INTO alert_log(time, src_ip, dst_ip, dst_port, attack_type, level, description, source) "
        "VALUES (?,?,?,?,?,?,?,?)", rows)
    for ip in ATTACKERS:
        cur.execute("INSERT OR IGNORE INTO blacklist(ip, block_time, status, reason) VALUES (?,?,?,?)",
                    (ip, now.strftime("%Y-%m-%d %H:%M:%S"), "已标记", "端口扫描攻击"))
    conn.commit()
    conn.close()

    print(f"[OK] 已写入 {len(rows)} 条告警，攻击源 {len(ATTACKERS)} 个，时间跨度 "
          f"{rows[0][0]} ~ {rows[-1][0]}")
    print("提示：公网 IP 的归属地由后端调用 ip-api 解析，首次查询需联网；")
    print("      录制前请先在大屏上悬停一遍，确认提示框里出现「归属地」一行。")


if __name__ == "__main__":
    main()
