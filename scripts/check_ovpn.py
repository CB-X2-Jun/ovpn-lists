#!/usr/bin/env python3
"""
OpenVPN Checker

读取 list.txt（filename.ovpn|CC），对每条：
  1. 按加权策略抽样本批要测的节点（新节点必选，老节点按 1/(total+1) 反比加权）
  2. openvpn --config public/configs/<file> --route-nopull --dev tun0
  3. 等 tun0 拿到 IPv4 地址
  4. 给三个出口 IP 源加 /32 路由
  5. 通过 tun0 依次尝试三个出口 IP 源，每源一次、两轮
  6. ipinfo.io lite 查询出口 IP 的国家和 ASN
  7. 清理隧道

记录真延迟（只计成功那次 curl 的耗时；隧道启动、tun0 就绪、失败重试均不计入）。

结果写入 public/ovpns.json（全量）与 data/history.json（全量历史）。
必须以 root 运行（需要操作 tun 接口与路由）。
"""
import json
import os
import random
import re
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from country_map import COUNTRY_MAP

BASE          = Path(__file__).resolve().parent.parent
LIST_FILE     = BASE / "list.txt"
CONFIG_DIR    = BASE / "public" / "configs"
PUBLIC_FILE   = BASE / "public" / "ovpns.json"
HISTORY_FILE  = BASE / "data" / "history.json"

CONNECT_TIMEOUT = 55
CURL_TIMEOUT    = 14
TUN_IFACE       = "tun0"
BATCH_SIZE      = 10
IPINFO_TOKEN    = os.environ.get("IPINFO_TOKEN", "").strip()

EXIT_IP_SOURCES = [
    {"name": "ipify",       "url": "https://api64.ipify.org", "fmt": "text"},
    {"name": "ifconfig.me", "url": "https://ifconfig.me/ip",  "fmt": "text"},
    {"name": "api.i.pn",    "url": "https://api.i.pn/json",   "fmt": "json", "key": "query"},
]

SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\.ovpn$")


def parse_line(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if "|" not in line:
        return None
    name, _, cc = line.partition("|")
    name, cc = name.strip(), cc.strip().upper()
    if not SAFE_NAME_RE.match(name):
        return None
    if not re.match(r"^[A-Z]{2}$", cc):
        return None
    return {"file": name, "country": cc}


def select_nodes(history_map, all_ids, batch):
    """根据测试次数选择本批要测的节点。

    - total == 0 的新节点必选（即使超过 batch，也全部选）
    - 剩余名额从 total > 0 的节点按 w = 1/(total+1) 加权无放回抽样
    """
    new_ids = [nid for nid in all_ids if history_map.get(nid, {}).get("total", 0) == 0]
    if len(new_ids) >= batch:
        return new_ids

    remaining = batch - len(new_ids)
    old_ids = [nid for nid in all_ids if history_map.get(nid, {}).get("total", 0) > 0]
    if len(old_ids) <= remaining:
        return new_ids + old_ids

    # Efraimidis-Spirakis：key = U^(1/w)，取 key 最大的 k 个
    keyed = []
    for nid in old_ids:
        w = 1.0 / (history_map[nid]["total"] + 1)
        keyed.append((random.random() ** (1.0 / w), nid))
    keyed.sort(reverse=True)
    return new_ids + [nid for _, nid in keyed[:remaining]]


def run(cmd, timeout=None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        class R:
            returncode = -1
            stdout = ""
            stderr = "timeout"
        return R()


def resolve_targets():
    ips = []
    for src in EXIT_IP_SOURCES:
        host = urllib.parse.urlparse(src["url"]).hostname
        try:
            ip = socket.gethostbyname(host)
            ips.append(ip)
            print(f"[target] {host} → {ip}")
        except Exception as e:
            print(f"[target] {host} 解析失败: {e}")
    return ips


def setup_routes(target_ips):
    for ip in target_ips:
        r = run(["ip", "route", "replace", f"{ip}/32", "dev", TUN_IFACE])
        if not r or r.returncode != 0:
            err = (r.stderr or "").strip()[:120] if r else "timeout"
            print(f"    [route] 加路由 {ip}/32 失败: {err}")


def cleanup():
    run(["pkill", "-9", "-f", "openvpn"])
    time.sleep(1)
    run(["ip", "link", "delete", TUN_IFACE])
    time.sleep(0.5)


def wait_for_tun(ifname=TUN_IFACE, timeout=CONNECT_TIMEOUT):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = run(["ip", "-4", "addr", "show", ifname])
        if r and r.returncode == 0 and "inet " in r.stdout:
            return True
        time.sleep(0.5)
    return False


def _parse_exit_body(src, body):
    if src["fmt"] == "text":
        s = body.strip()
        if not s or "\n" in s or " " in s:
            return None
        return s
    if src["fmt"] == "json":
        try:
            data = json.loads(body)
        except Exception:
            return None
        v = data.get(src["key"])
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def curl_exit_ip(ifname=TUN_IFACE):
    """返回 (exit_ip, curl_duration_ms)。
    curl_duration_ms 只算成功那一次的耗时，失败重试的时间不计入延迟。"""
    for round_idx in range(2):
        for src in EXIT_IP_SOURCES:
            curl_start = time.time()
            r = run([
                "curl", "-sS",
                "--interface", ifname,
                "--max-time", str(CURL_TIMEOUT),
                "--connect-timeout", str(CURL_TIMEOUT),
                src["url"],
            ], timeout=CURL_TIMEOUT + 3)

            if not r or r.returncode != 0:
                rc  = r.returncode if r else "None"
                err = (r.stderr or "").strip()[:120] if r else "timeout"
                print(f"    [exit-ip:{src['name']}] round {round_idx + 1} rc={rc} err={err}")
                continue

            ip = _parse_exit_body(src, r.stdout)
            if not ip:
                print(f"    [exit-ip:{src['name']}] invalid body: {r.stdout[:80]!r}")
                continue

            return ip, int((time.time() - curl_start) * 1000)

        if round_idx == 0:
            time.sleep(1)

    return None, None


def check_one(rec, target_ips):
    cleanup()

    config_path = CONFIG_DIR / rec["file"]
    if not config_path.exists():
        print(f"    [缺失] {config_path}")
        return None

    log_path = Path("/tmp/ovpn.log")
    if log_path.exists():
        log_path.unlink()

    cmd = [
        "openvpn",
        "--config", str(config_path),
        "--dev", TUN_IFACE,
        "--route-nopull",
        "--tls-version-min", "1.0",
        "--tls-cipher", "DEFAULT:@SECLEVEL=1",
        "--connect-retry-max", "1",       # 失败只试一次，不无限翻倍重试
        "--connect-timeout", "50",        # 让 OpenVPN 自己也等 50 秒
        "--server-poll-timeout", "50",    # 多 remote 轮询时的等待时间
        "--daemon",
        "--log", str(log_path),
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            print(f"    [openvpn 启动失败] rc={r.returncode} {r.stderr.strip()[:200]}")
            return None
    except Exception as e:
        print(f"    [openvpn 异常] {e}")
        return None

    try:
        if not wait_for_tun(TUN_IFACE, CONNECT_TIMEOUT):
            print("    [等待 tun0 inet 超时]")
            if log_path.exists():
                tail = "\n".join(log_path.read_text(errors="ignore").splitlines()[-15:])
                print(f"    [ovpn.log 尾部]\n{tail}")
            return None

        setup_routes(target_ips)

        exit_ip, curl_dur = curl_exit_ip(TUN_IFACE)
        if not exit_ip:
            print("    [curl 失败]")
            tun = run(["ip", "-4", "addr", "show", TUN_IFACE])
            routes = run(["ip", "route"])
            print(f"    [tun0] {(tun.stdout or '').strip()[:200]}")
            print(f"    [routes] {(routes.stdout or '').strip()[:400]}")
            return None

        return exit_ip, curl_dur
    finally:
        cleanup()


_ipinfo_cache = {}


def ipinfo_lookup(ip):
    if not IPINFO_TOKEN:
        return None
    clean = ip.strip("[]")
    if clean in _ipinfo_cache:
        return _ipinfo_cache[clean]

    url = f"https://api.ipinfo.io/lite/{urllib.parse.quote(clean, safe='')}?token={IPINFO_TOKEN}"
    info = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ovpn-check/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            info = {
                "country": (data.get("country_code") or "").upper() or None,
                "asn": data.get("asn") or None,
                "as_name": data.get("as_name") or None,
            }
    except urllib.error.HTTPError as e:
        if e.code == 429:
            print("    [ipinfo] 429 超限")
        else:
            print(f"    [ipinfo] HTTP {e.code}")
    except Exception as e:
        print(f"    [ipinfo] {e}")

    _ipinfo_cache[clean] = info
    return info


def main():
    target_ips = resolve_targets()
    if not target_ips:
        print("无法解析任何目标 IP，退出")
        return

    if not CONFIG_DIR.exists():
        print(f"配置目录不存在: {CONFIG_DIR}")
        return

    all_nodes = []
    for raw in LIST_FILE.read_text(encoding="utf-8").splitlines():
        parsed = parse_line(raw)
        if not parsed:
            if raw.strip() and not raw.strip().startswith("#"):
                print(f"[skip] 格式错误: {raw!r}")
            continue
        all_nodes.append((parsed["file"], parsed))

    if not all_nodes:
        print("list.txt 中没有有效条目")
        return

    history = {}
    if HISTORY_FILE.exists():
        try:
            for rec in json.loads(HISTORY_FILE.read_text(encoding="utf-8")):
                history[rec["id"]] = rec
        except Exception:
            pass

    history_map = {nid: history.get(nid, {}) for nid, _ in all_nodes}
    selected = set(select_nodes(history_map, [nid for nid, _ in all_nodes], BATCH_SIZE))
    print(f"[batch] 本批选中 {len(selected)} / 共 {len(all_nodes)}")

    now = int(time.time())

    for pid, parsed in all_nodes:
        rec = history.get(pid) or {"id": pid, "success": 0, "total": 0}
        rec["file"] = parsed["file"]
        rec.setdefault("country", parsed["country"])
        rec.setdefault("country_cn", COUNTRY_MAP.get(parsed["country"], parsed["country"]))
        history[pid] = rec

        if pid not in selected:
            print(f"[skip] {pid} 本轮未选中（total={rec.get('total', 0)}）")
            continue

        rec["total"] = rec.get("total", 0) + 1
        rec["last_check"] = now  # <--- 无论成功失败，都记录检测时间

        print(f"[*] {parsed['file']} ({parsed['country']}) ...")
        res = check_one(parsed, target_ips)
        if not res:
            print("    ✗ 失败")
            rec["last_result"] = "fail"  # <--- 记录最新状态为失败
            continue

        exit_ip, latency = res
        old_exit_ip = rec.get("exit_ip")

        rec["exit_ip"] = exit_ip
        rec["latency"] = latency
        rec["success"] = rec.get("success", 0) + 1
        rec["last_result"] = "success"  # <--- 记录最新状态为成功

        info = ipinfo_lookup(exit_ip)
        if info and info.get("country"):
            rec["country"] = info["country"]
            rec["country_cn"] = COUNTRY_MAP.get(info["country"], info["country"])
            rec["asn"] = info.get("asn")
            rec["as_name"] = info.get("as_name")
            rec["country_source"] = "ipinfo"
        else:
            rec["country"] = parsed["country"]
            rec["country_cn"] = COUNTRY_MAP.get(parsed["country"], parsed["country"])
            rec["country_source"] = "fallback"
            if old_exit_ip != exit_ip:
                rec.pop("asn", None)
                rec.pop("as_name", None)

        print(f"    ✓ {latency}ms exit={exit_ip} → {rec['country']} ({rec.get('country_source')})")

    # 输出全量节点（含未测过的），保持 list.txt 顺序
    results = [history[nid] for nid, _ in all_nodes]

    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC_FILE.parent.mkdir(parents=True, exist_ok=True)
    HISTORY_FILE.write_text(
        json.dumps(list(history.values()), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    PUBLIC_FILE.write_text(
        json.dumps(results, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    available = sum(1 for r in results if r.get("latency", 0) > 0)
    print(f"\n完成：本批测 {len(selected)} / 全量 {len(all_nodes)} / 累计可用 {available}")


if __name__ == "__main__":
    main()
