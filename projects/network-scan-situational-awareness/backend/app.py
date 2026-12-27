"""
同学B - 告警接收与查询后端（联调版）
====================================
功能清单：
  1. POST /api/alert      单条告警上报
  2. POST /api/batch-alert 批量告警上报
  3. GET  /api/logs       查询告警日志（分页/等级过滤/关键词）
  4. GET  /api/stats      攻击统计（含安全评分、IP归属地）
  5. GET/POST/DELETE /api/blacklist 黑名单管理
  6. GET  /api/topology /api/topology-status 拓扑数据
  7. GET  /api/dashboard  大屏一次性聚合数据
  8. GET  /api/trend      过去24小时攻击趋势（新增）
  9. GET  /api/health     健康检查

运行：
    python backend/app.py             # 默认 127.0.0.1:5000
    python backend/app.py --port 5001
"""

import argparse
import math
import os
import sqlite3
from datetime import datetime, timedelta

from flask import Flask, jsonify, request
from flask_cors import CORS

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.environ.get("ALERT_DB_NAME", os.path.join(BASE_DIR, "alert_database.db"))

ATTACK_WINDOW_SECONDS = int(os.environ.get("ATTACK_WINDOW_SECONDS", "30"))

app = Flask(__name__)
CORS(app)

TIME_FMT = "%Y-%m-%d %H:%M:%S"

LEVEL_ALIASES = {
    "high": "high", "高危": "high", "高": "high",
    "medium": "medium", "middle": "medium", "mid": "medium", "中危": "medium", "中": "medium",
    "low": "low", "低危": "low", "低": "low",
}

IP_GEO_CACHE = {}

# 离线兜底：无外网 / 接口被限流时，用本地表给出归属地，避免大屏显示"未知"。
# 仅收录常见演示地址，正常联网时仍以 ip-api 的实时结果为准。
IP_GEO_OFFLINE = {
    "45.155.205.233": {"country": "俄罗斯联邦", "city": "圣彼得堡"},
    "89.248.165.74": {"country": "荷兰", "city": "阿姆斯特丹"},
    "185.220.101.34": {"country": "德国", "city": "哈弗尔河畔勃兰登堡"},
    "103.75.190.14": {"country": "马来西亚", "city": "吉隆坡"},
    "5.188.206.138": {"country": "美国", "city": "戈尔登"},
    "80.94.95.5": {"country": "匈牙利", "city": "布达佩斯"},
    "141.98.10.181": {"country": "立陶宛", "city": "考那斯"},
    "193.32.162.157": {"country": "荷兰", "city": "阿姆斯特丹"},
    "218.92.0.107": {"country": "中国", "city": "南京"},
    "61.177.172.13": {"country": "中国", "city": "南京"},
}


def get_ip_geo(ip):
    if not ip or ip == "unknown":
        return {"country": "-", "city": ""}
    if ip in IP_GEO_CACHE:
        return IP_GEO_CACHE[ip]
    private = (
        ip.startswith("127.") or ip.startswith("10.") or
        ip.startswith("192.168.") or ip.startswith("172.") or
        ip.startswith("0.") or ip.startswith("169.254.")
    )
    if private:
        IP_GEO_CACHE[ip] = {"country": "内网", "city": "本地网段"}
        return IP_GEO_CACHE[ip]
    try:
        import requests as _req
        r = _req.get(f"http://ip-api.com/json/{ip}?lang=zh-CN&fields=status,country,city", timeout=3)
        data = r.json()
        if data.get("status") == "success":
            geo = {"country": data.get("country", "未知"), "city": data.get("city", "")}
        else:
            geo = IP_GEO_OFFLINE.get(ip, {"country": "未知", "city": ""})
    except Exception:
        geo = IP_GEO_OFFLINE.get(ip, {"country": "未知", "city": ""})
    IP_GEO_CACHE[ip] = geo
    return geo


def calc_security_score(summary):
    high = summary.get("high", 0)
    medium = summary.get("medium", 0)
    low = summary.get("low", 0)
    danger = high * 10 + medium * 3 + low * 1
    score = max(0, min(100, 100 * math.exp(-danger / 30)))
    return round(score, 1)


# ========== 数据库 ==========
def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_column(cur, table, column, ddl):
    cols = [r[1] for r in cur.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in cols:
        cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
        print(f"[DB] 为 {table} 补充字段 {column}")


def init_database():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('''
        CREATE TABLE IF NOT EXISTS alert_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            dst_ip TEXT,
            attack_type TEXT,
            level TEXT,
            description TEXT
        )
    ''')
    cur.execute('''
        CREATE TABLE IF NOT EXISTS blacklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT UNIQUE NOT NULL,
            block_time TEXT NOT NULL,
            status TEXT DEFAULT '已标记'
        )
    ''')
    _ensure_column(cur, "alert_log", "dst_port", "INTEGER")
    _ensure_column(cur, "alert_log", "source", "TEXT")
    _ensure_column(cur, "blacklist", "reason", "TEXT")
    conn.commit()
    conn.close()
    print(f"[DB] 数据库就绪: {DB_NAME}")


def reset_database():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM alert_log")
    cur.execute("DELETE FROM blacklist")
    conn.commit()
    conn.close()
    print("[DB] 已清空旧数据")


def normalize_level(value, default="low"):
    if value is None:
        return default
    return LEVEL_ALIASES.get(str(value).strip().lower(), LEVEL_ALIASES.get(str(value).strip(), default))


def to_int(value, default=None):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def parse_alert(data):
    level = normalize_level(
        data.get("level", data.get("risk_level", data.get("severity"))), default="low"
    )
    attack_type = data.get("attack_type") or data.get("type") or "未知"
    src_ip = data.get("src_ip") or data.get("source_ip") or "unknown"
    dst_ip = data.get("dst_ip") or data.get("target_ip") or "-"
    description = data.get("description") or data.get("details") or ""
    dst_port = to_int(data.get("dst_port") or data.get("port"))

    return {
        "time": data.get("time") or data.get("timestamp") or datetime.now().strftime(TIME_FMT),
        "src_ip": str(src_ip),
        "dst_ip": str(dst_ip),
        "dst_port": dst_port,
        "attack_type": str(attack_type),
        "level": level,
        "description": str(description),
        "source": data.get("source", "scanner"),
    }


def insert_one_alert(cur, alert, now_str):
    cur.execute('''
        INSERT INTO alert_log(time, src_ip, dst_ip, dst_port, attack_type, level, description, source)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        now_str, alert["src_ip"], alert["dst_ip"], alert["dst_port"],
        alert["attack_type"], alert["level"], alert["description"], alert["source"],
    ))
    src_ip = alert["src_ip"]
    if src_ip and src_ip != "unknown":
        cur.execute("SELECT id FROM blacklist WHERE ip = ?", (src_ip,))
        if cur.fetchone() is None:
            cur.execute(
                "INSERT OR IGNORE INTO blacklist(ip, block_time, status, reason) VALUES (?, ?, ?, ?)",
                (src_ip, now_str, "已标记", alert["attack_type"]),
            )


# ========== 接口1 POST /api/alert 单条告警上报 ==========
@app.route("/api/alert", methods=["POST"])
def alert_receive():
    try:
        data = request.get_json(silent=True)
        if not data:
            return jsonify({"code": 400, "msg": "请求数据为空"}), 400
        now_str = datetime.now().strftime(TIME_FMT)
        alert = parse_alert(data)

        conn = get_db_connection()
        cur = conn.cursor()
        insert_one_alert(cur, alert, now_str)
        conn.commit()
        new_id = cur.lastrowid
        conn.close()
        return jsonify({"code": 200, "msg": "告警保存成功", "id": new_id}), 200
    except Exception as err:
        return jsonify({"code": 500, "msg": str(err)}), 500


# ========== 接口1b POST /api/batch-alert 批量告警上报 ==========
@app.route("/api/batch-alert", methods=["POST"])
def batch_alert_receive():
    try:
        payload = request.get_json(silent=True)
        if isinstance(payload, dict):
            items = payload.get("alerts") or payload.get("data") or []
        elif isinstance(payload, list):
            items = payload
        else:
            items = []
        if not items:
            return jsonify({"code": 400, "msg": "alerts 不能为空"}), 400

        now_str = datetime.now().strftime(TIME_FMT)
        conn = get_db_connection()
        cur = conn.cursor()
        for raw in items:
            insert_one_alert(cur, parse_alert(raw), now_str)
        conn.commit()
        conn.close()
        return jsonify({"code": 200, "msg": f"批量保存成功，共 {len(items)} 条", "count": len(items)}), 200
    except Exception as err:
        return jsonify({"code": 500, "msg": str(err)}), 500


# ========== 接口2 GET /api/logs 查询告警日志 ==========
@app.route("/api/logs", methods=["GET"])
def get_alert_logs():
    try:
        level = request.args.get("level")
        keyword = request.args.get("q")
        page = max(to_int(request.args.get("page"), 1), 1)
        size = min(max(to_int(request.args.get("size"), 200), 1), 1000)

        where, params = [], []
        if level and level != "all":
            where.append("level = ?")
            params.append(normalize_level(level))
        if keyword:
            where.append("(src_ip LIKE ? OR attack_type LIKE ? OR description LIKE ?)")
            params.extend([f"%{keyword}%"] * 3)
        where_sql = ("WHERE " + " AND ".join(where)) if where else ""

        conn = get_db_connection()
        cur = conn.cursor()
        total = cur.execute(f"SELECT COUNT(*) FROM alert_log {where_sql}", params).fetchone()[0]
        rows = cur.execute(
            f"SELECT * FROM alert_log {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [size, (page - 1) * size],
        ).fetchall()
        conn.close()

        return jsonify({
            "total": total,
            "page": page,
            "size": size,
            "list": [dict(r) for r in rows],
        }), 200
    except Exception as err:
        return jsonify({"msg": str(err)}), 500


# ========== 接口3 GET /api/stats 攻击统计 ==========
@app.route("/api/stats", methods=["GET"])
def get_statistics():
    try:
        conn = get_db_connection()
        cur = conn.cursor()

        level_rows = cur.execute("SELECT level, COUNT(*) AS c FROM alert_log GROUP BY level").fetchall()
        summary = {"high": 0, "medium": 0, "low": 0}
        for r in level_rows:
            summary[normalize_level(r["level"])] = r["c"]
        total = sum(summary.values())

        ip_rows = cur.execute(
            "SELECT src_ip, COUNT(*) AS count FROM alert_log GROUP BY src_ip ORDER BY count DESC LIMIT 10"
        ).fetchall()
        ip_ranking = []
        for r in ip_rows:
            geo = get_ip_geo(r["src_ip"])
            ip_ranking.append({"ip": r["src_ip"], "count": r["count"], "geo": geo})

        port_rows = cur.execute(
            "SELECT dst_port, COUNT(*) AS count FROM alert_log WHERE dst_port IS NOT NULL "
            "GROUP BY dst_port ORDER BY count DESC LIMIT 10"
        ).fetchall()
        port_distribution = [{"port": r["dst_port"], "count": r["count"]} for r in port_rows]
        if not port_distribution:
            dst_rows = cur.execute(
                "SELECT dst_ip, COUNT(*) AS count FROM alert_log GROUP BY dst_ip ORDER BY count DESC LIMIT 10"
            ).fetchall()
            port_distribution = [{"port": r["dst_ip"], "count": r["count"]} for r in dst_rows]

        type_rows = cur.execute(
            "SELECT attack_type, COUNT(*) AS count FROM alert_log GROUP BY attack_type ORDER BY count DESC LIMIT 8"
        ).fetchall()
        type_distribution = [{"type": r["attack_type"], "count": r["count"]} for r in type_rows]

        last_row = cur.execute("SELECT time FROM alert_log ORDER BY id DESC LIMIT 1").fetchone()
        conn.close()

        score = calc_security_score(summary)
        if score >= 80:
            score_level = {"label": "安全", "color": "#68d391"}
        elif score >= 50:
            score_level = {"label": "关注", "color": "#f6e05e"}
        elif score >= 30:
            score_level = {"label": "警告", "color": "#f6ad55"}
        else:
            score_level = {"label": "危险", "color": "#fc8181"}

        return jsonify({
            "summary": summary,
            "total": total,
            "ip_ranking": ip_ranking,
            "port_distribution": port_distribution,
            "type_distribution": type_distribution,
            "last_alert_time": last_row["time"] if last_row else None,
            "security_score": score,
            "score_level": score_level,
        }), 200
    except Exception as err:
        return jsonify({"msg": str(err)}), 500


# ========== 接口4 GET/POST/DELETE /api/blacklist ==========
@app.route("/api/blacklist", methods=["GET"])
def get_black_list():
    try:
        conn = get_db_connection()
        rows = conn.execute("SELECT * FROM blacklist ORDER BY id DESC").fetchall()
        conn.close()
        res = [dict(r) for r in rows]
        return jsonify({"total": len(res), "list": res}), 200
    except Exception as err:
        return jsonify({"msg": str(err)}), 500


@app.route("/api/blacklist", methods=["POST"])
def add_blacklist():
    try:
        data = request.get_json(silent=True) or {}
        ip = (data.get("ip") or "").strip()
        if not ip:
            return jsonify({"code": 400, "msg": "ip 不能为空"}), 400
        now_str = datetime.now().strftime(TIME_FMT)
        conn = get_db_connection()
        conn.execute(
            "INSERT OR IGNORE INTO blacklist(ip, block_time, status, reason) VALUES (?, ?, ?, ?)",
            (ip, now_str, data.get("status", "已标记"), data.get("reason", "手动添加")),
        )
        conn.commit()
        conn.close()
        return jsonify({"code": 200, "msg": "已加入黑名单", "ip": ip}), 200
    except Exception as err:
        return jsonify({"code": 500, "msg": str(err)}), 500


@app.route("/api/blacklist/<ip>", methods=["DELETE"])
def remove_blacklist(ip):
    try:
        conn = get_db_connection()
        conn.execute("DELETE FROM blacklist WHERE ip = ?", (ip,))
        conn.commit()
        conn.close()
        return jsonify({"code": 200, "msg": "已解除", "ip": ip}), 200
    except Exception as err:
        return jsonify({"code": 500, "msg": str(err)}), 500


# ========== 接口5 GET /api/topology-status 实时攻击状态 ==========
def _attack_status(cur):
    last = cur.execute(
        "SELECT time, src_ip, dst_ip, attack_type, level FROM alert_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    result = {
        "is_under_attack": False,
        "attacker_ip": "",
        "target": "",
        "attack_type": "",
        "level": "",
        "last_time": None,
    }
    if last:
        try:
            last_dt = datetime.strptime(last["time"], TIME_FMT)
        except ValueError:
            return result
        result["last_time"] = last["time"]
        if (datetime.now() - last_dt).total_seconds() <= ATTACK_WINDOW_SECONDS:
            result.update({
                "is_under_attack": True,
                "attacker_ip": last["src_ip"],
                "target": last["dst_ip"],
                "attack_type": last["attack_type"],
                "level": normalize_level(last["level"]),
            })
    return result


@app.route("/api/topology-status", methods=["GET"])
def topology_attack_status():
    try:
        conn = get_db_connection()
        res = _attack_status(conn.cursor())
        conn.close()
        return jsonify(res), 200
    except Exception as err:
        print("topology-status 接口错误：", err)
        return jsonify({"is_under_attack": False, "attacker_ip": ""}), 200


# ========== 接口6 GET /api/topology 拓扑图数据 ==========
@app.route("/api/topology", methods=["GET"])
def topology_data():
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        status = _attack_status(cur)
        rows = cur.execute(
            "SELECT src_ip, COUNT(*) AS c FROM alert_log WHERE src_ip != 'unknown' "
            "GROUP BY src_ip ORDER BY MAX(id) DESC LIMIT 6"
        ).fetchall()
        attack_nodes = [{"ip": r["src_ip"], "count": r["c"]} for r in rows]
        targets = cur.execute(
            "SELECT dst_ip, COUNT(*) AS c FROM alert_log "
            "WHERE dst_ip IS NOT NULL AND dst_ip != '-' AND dst_ip != 'unknown' "
            "GROUP BY dst_ip ORDER BY c DESC LIMIT 3"
        ).fetchall()
        target_nodes = [{"ip": r["dst_ip"], "count": r["c"]} for r in targets]
        conn.close()
        server_ip = target_nodes[0]["ip"] if target_nodes else "172.20.10.1"
        return jsonify({
            "server": server_ip,
            "targets": target_nodes,
            "attackers": attack_nodes,
            "status": status,
        }), 200
    except Exception as err:
        return jsonify({"msg": str(err)}), 500


# ========== 接口7b GET /api/trend 攻击趋势（过去24小时按小时） ==========
@app.route("/api/trend", methods=["GET"])
def get_trend():
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        now = datetime.now()
        hours = []
        for i in range(23, -1, -1):
            h = now - timedelta(hours=i)
            hours.append(h.strftime("%Y-%m-%d %H:00"))
        rows = cur.execute(
            "SELECT substr(time,1,13) as hour, level, COUNT(*) as c FROM alert_log "
            "WHERE time >= ? GROUP BY hour, level",
            ((now - timedelta(hours=24)).strftime(TIME_FMT),)
        ).fetchall()
        conn.close()
        hour_map = {h[:13]: {"high": 0, "medium": 0, "low": 0, "total": 0} for h in hours}
        for r in rows:
            h_key = r["hour"]
            lv = normalize_level(r["level"])
            if h_key in hour_map:
                hour_map[h_key][lv] = r["c"]
                hour_map[h_key]["total"] += r["c"]
        result = []
        for h in hours:
            key = h[:13]
            result.append({"hour": key[11:], **hour_map[key]})
        return jsonify({"data": result}), 200
    except Exception as err:
        return jsonify({"msg": str(err)}), 500


# ========== 接口7 GET /api/dashboard 大屏一次性取数 ==========
@app.route("/api/dashboard", methods=["GET"])
def dashboard():
    try:
        stats = get_statistics()[0].get_json()
        logs = get_alert_logs()[0].get_json()
        bl = get_black_list()[0].get_json()
        topo = topology_data()[0].get_json()
        trend = get_trend()[0].get_json()
        return jsonify({
            "code": 200,
            "server_time": datetime.now().strftime(TIME_FMT),
            "stats": stats,
            "logs": logs,
            "blacklist": bl,
            "topology": topo,
            "trend": trend,
        }), 200
    except Exception as err:
        return jsonify({"code": 500, "msg": str(err)}), 500


# ========== 探针控制（默认关闭） ==========
@app.route("/api/scan/run", methods=["POST"])
def run_scan():
    return jsonify({
        "code": 501,
        "msg": "该功能默认关闭：请直接在 scanner 目录下运行 python main.py --target ... 进行扫描",
    }), 501


# ========== 健康检查 ==========
@app.route("/api/health", methods=["GET"])
def health():
    try:
        conn = get_db_connection()
        count = conn.execute("SELECT COUNT(*) FROM alert_log").fetchone()[0]
        conn.close()
        return jsonify({
            "code": 200,
            "status": "ok",
            "db": DB_NAME,
            "alert_count": count,
            "server_time": datetime.now().strftime(TIME_FMT),
        }), 200
    except Exception as err:
        return jsonify({"code": 500, "status": "error", "msg": str(err)}), 500


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="告警后端服务 - 同学B（联调版）")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    init_database()
    print(f"[SERVE] http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=False, threaded=True)