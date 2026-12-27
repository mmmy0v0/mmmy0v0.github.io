"""
配置文件 - 定义扫描目标、端口范围、告警参数等
同学A的核心配置，B和C同学通过统一接口获取数据，不要修改这里的JSON格式！
"""

# ============ 扫描目标配置 ============
# 要扫描的目标IP列表（可以是单个IP或网段）
SCAN_TARGETS = [
    "127.0.0.1",          # 本机（方便测试，一定能通）
    "192.168.1.1",        # 路由器
]

# 默认扫描的端口范围（常用端口）
COMMON_PORTS = [
    21,    # FTP
    22,    # SSH
    23,    # Telnet
    25,    # SMTP
    53,    # DNS
    80,    # HTTP
    110,   # POP3
    143,   # IMAP
    443,   # HTTPS
    445,   # SMB
    993,   # IMAPS
    995,   # POP3S
    3306,  # MySQL
    3389,  # RDP
    5432,  # PostgreSQL
    6379,  # Redis
    8080,  # HTTP代理
    8443,  # HTTPS备用
    27017, # MongoDB
]

# ============ 扫描参数 ============
PING_TIMEOUT = 2          # Ping超时时间（秒）
PING_RETRY = 2            # Ping重试次数
SYN_TIMEOUT = 1           # SYN扫描超时（秒）
TCP_TIMEOUT = 1           # TCP Connect超时（秒）
SCAN_INTERVAL = 60        # 扫描间隔（秒），定时扫描用
THREAD_POOL_SIZE = 50     # 并发线程数

# ============ 告警阈值 ============
BLACKLIST_CONDITIONS = {
    "high_open_port_count": 10,      # 开放端口超过此数 -> 高危
    "syn_scan_port_threshold": 20,   # SYN扫描涉及端口数超过此 -> 记为扫描行为
    "port_scan_attack_count": 50,    # 短时间内连接此多端口视为攻击
}

# 监控网段（用于生成接口3中的monitor_ips字段）
MONITOR_SEGMENTS = [
    "192.168.1.0/24",
    "127.0.0.0/8",
]

# ============ 输出路径 ============
OUTPUT_FILE = "scan_output.json"   # 本地调试输出文件