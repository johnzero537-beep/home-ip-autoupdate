#!/usr/bin/env python3
"""Generate strict pure-residential VPN Gate provider pools for Mihomo.

Gate (King's rule): ip.xbuding.com risk <= 36%, residential/ISP type,
never Mobile/Hosting/IDC, TCP only, no public-vpn relays, and the OpenVPN
remote must be the same IP that was purity-checked.
Failure for a country keeps that country's previous provider file.
"""
import argparse
import base64
import concurrent.futures
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import sys
import time
import http.cookiejar
import urllib.parse
import urllib.request

COUNTRIES = ("JP", "KR", "US", "RU", "GB", "FR", "TH", "HK", "TW")
PVL_COUNTRIES = {"JP": "japan", "KR": "south-korea", "US": "usa",
                 "RU": "russia", "GB": "uk", "FR": "france",
                 "TH": "thailand", "HK": "hong-kong", "TW": "taiwan"}
# Misc pool: tail countries with only 1-3 pure residential nodes each,
# combined into one url-test group (exit country varies). Netherlands
# (3 pure) is folded in here instead of its own thin group.
MISC_COUNTRIES = {"BG": "bulgaria", "CR": "costa-rica", "ES": "spain",
                  "HU": "hungary", "IE": "ireland", "PT": "portugal",
                  "IN": "india", "ZA": "south-africa",
                  "EG": "egypt", "NL": "netherlands",
                  # 2026-12-19 rescan: PVL active TCP rows exist for these
                  # too; purity gate decides, thin ones just stay empty.
                  "UA": "ukraine", "CA": "canada", "AU": "australia",
                  "PL": "poland"}
PVL_COUNTRIES.update(MISC_COUNTRIES)
# Southeast Asia misc pool: TH has its own pool above (>=3 pure); the
# rest are too thin for single-country groups (2026-12-18 scan: PH 1
# pure IP but config gone, VN 0 pure, ID/MY/SG/KH/MM no active TCP,
# LA/BN absent from PublicVPNList), so they share one url-test group
# whose exit country varies. PH moved here from MISC to avoid dupes.
# PVL keys verified against the dataset except laos/brunei (no rows
# yet; harmless until the source adds them).
SEA_COUNTRIES = {"VN": "vietnam", "PH": "philippines", "ID": "indonesia",
                 "MY": "malaysia", "SG": "singapore", "KH": "cambodia",
                 "MM": "myanmar", "LA": "laos", "BN": "brunei"}
PVL_COUNTRIES.update(SEA_COUNTRIES)
PVL_DATA = "https://publicvpnlist.com/local/api/vpn-data.php?status=all"
MAX_RISK = 36
# Purity can flip within hours (2026-12-20: a MY exit went 28% -> 72%
# while its pool was kept_previous), so keep the cache short and
# revalidate kept pools fresh every run (see revalidate_previous).
CACHE_TTL = 2 * 3600
# Stability gate (King: keep only stable nodes, prune the rest):
# VPN Gate candidates need >=10 Mbps advertised speed and ping <=200ms;
# PublicVPNList candidates need >=1 Mbps measured throughput, tunnel RTT
# <=500ms and a successful check within the last 72 hours.
VG_MIN_SPEED = 10_000_000
VG_MAX_PING = 200
PVL_MIN_MBPS = 1.0
# Thin pools: 0.5Mbps floor so a pure GB/HK node is not stability-killed;
# purity gate unchanged. Fast nodes still sort first.
PVL_MIN_MBPS_THIN = {"GB": 0.5, "FR": 0.5, "TH": 0.5, "HK": 0.5, "TW": 0.5}
PVL_MAX_RTT_MS = 500
PVL_MAX_AGE_H = 72
MIRROR_MANIFEST = "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/latest.json"
OFFICIAL_CSV = "https://www.vpngate.net/api/iphone/"


def fetch(url, timeout=45, user_agent="home-ip-autoupdate/1.0"):
    req = urllib.request.Request(url, headers={"User-Agent": user_agent})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_csv():
    """Prefer the hash-verified GitHub mirror; fall back to VPN Gate."""
    try:
        manifest = json.loads(fetch(MIRROR_MANIFEST, 30))
        commit = manifest["data_commit"]
        expected = manifest["files"]["data/vpngate.csv"]["sha256"]
        data = fetch(
            f"https://gcore.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@{commit}/data/vpngate.csv",
            60,
        )
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("mirror sha256 mismatch")
        return data.decode("utf-8", "replace"), manifest.get("fetched_at"), "github-mirror"
    except Exception as exc:  # noqa: BLE001 - fall back to official source
        print(f"mirror failed ({exc}); trying official VPN Gate", file=sys.stderr)
    try:
        data = fetch("https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html", 60)
        return data.decode("utf-8", "replace"), None, "github-mirror-2"
    except Exception as exc:  # noqa: BLE001
        print(f"mirror2 failed ({exc}); trying official VPN Gate", file=sys.stderr)
    data = fetch(OFFICIAL_CSV, 60)
    return data.decode("utf-8", "replace"), None, "vpngate-official"


def parse_rows(text):
    lines = [line for line in text.splitlines() if line and not line.startswith("*")]
    if not lines:
        return []
    # VPN Gate prefixes the header with '#'.
    lines[0] = lines[0].lstrip("#")
    return list(csv.DictReader(io.StringIO("\n".join(lines))))


def block(cfg, tag):
    match = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", cfg, re.S)
    return match.group(1).strip() if match else None


def parse_ovpn(encoded):
    cfg = base64.b64decode("".join(str(encoded).split()), validate=True).decode(
        "utf-8", "replace"
    )
    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    proto = re.search(r"^proto\s+([A-Za-z0-9-]+)", cfg, re.M)
    cipher = re.search(r"^cipher\s+(\S+)", cfg, re.M)
    auth = re.search(r"^auth\s+(\S+)", cfg, re.M)
    return {
        "server": remote.group(1) if remote else None,
        "port": int(remote.group(2)) if remote else None,
        "proto": proto.group(1).lower() if proto else None,
        "cipher": cipher.group(1) if cipher else "AES-128-CBC",
        "auth": auth.group(1).upper() if auth else "SHA1",
        "ca": block(cfg, "ca"),
        "cert": block(cfg, "cert"),
        "key": block(cfg, "key"),
    }


def clean_part(value, limit=24):
    value = re.sub(r"[^A-Za-z0-9._-]", "-", str(value or ""))
    value = re.sub(r"-{2,}", "-", value).strip("-._")[:limit].strip("-._")
    return value or "node"


def candidates(rows, country):
    out = []
    seen_ips = set()
    for row in rows:
        if (row.get("CountryShort") or "").upper() != country:
            continue
        host = row.get("HostName") or ""
        ip = row.get("IP") or ""
        if not host or not ip or host.startswith("public-vpn") or ip in seen_ips:
            continue
        try:
            ipaddress.ip_address(ip)
            parsed = parse_ovpn(row["OpenVPN_ConfigData_Base64"])
        except Exception:  # noqa: BLE001 - untrusted public list
            continue
        # TCP only: the airport front cannot be relied on for UDP OpenVPN.
        if not (parsed["proto"] or "").startswith("tcp"):
            continue
        # The checked IP must be the IP we actually connect to.
        if parsed["server"] != ip or not parsed["ca"]:
            continue
        if not parsed["port"] or not 1 <= parsed["port"] <= 65535:
            continue
        if not all(re.fullmatch(r"[A-Za-z0-9._:-]+", str(parsed[k])) for k in ("server", "cipher", "auth")):
            continue
        seen_ips.add(ip)
        try:
            score = int(row.get("Score") or 0)
        except ValueError:
            score = 0
        try:
            speed = int(row.get("Speed") or 0)
        except ValueError:
            speed = 0
        # Stability gate: drop slow / high-ping volunteers outright.
        if speed < VG_MIN_SPEED:
            continue
        try:
            ping = int(row.get("Ping") or 0)
        except ValueError:
            ping = 0
        if ping > VG_MAX_PING:
            continue
        out.append({"row": row, "parsed": parsed, "ip": ip, "host": host,
                    "score": score, "speed": speed})
    out.sort(key=lambda item: (-item["score"], -item["speed"]))
    return out


def parse_purity(text):
    risk_match = re.search(r"Risk:\s*(\d+)%", text)
    type_match = re.search(r"Type:\s*(.+)", text)
    if not risk_match or not type_match:
        return None
    risk = int(risk_match.group(1))
    ip_type = type_match.group(1).strip()
    if risk > MAX_RISK:
        return None
    if re.search(r"Mobile|Hosting|IDC|Business|Education", ip_type, re.I):
        return None
    if not re.search(r"Residential|ISP", ip_type, re.I):
        return None
    return {"risk": risk, "type": ip_type}


def check_purity(ip, cache):
    now = int(time.time())
    cached = cache.get(ip)
    if cached and now - cached.get("checked_at", 0) < CACHE_TTL:
        return ip, cached.get("result")
    result = None
    try:
        # ip.xbuding.com serves its machine-readable text report to curl;
        # browser-like user agents receive the HTML page instead.
        text = fetch(f"https://ip.xbuding.com/ip/{ip}", 25,
                     user_agent="curl/8.0").decode("utf-8", "ignore")
        result = parse_purity(text)
    except Exception:  # noqa: BLE001 - unknown purity means excluded
        result = None
    cache[ip] = {"checked_at": now, "result": result}
    return ip, result


def proxy_dict(country, item, purity):
    parsed = item["parsed"]
    suffix = hashlib.sha1(f"{item['ip']}|{item['host']}".encode()).hexdigest()[:4]
    name = f"{country}纯净{100 - purity['risk']}-{clean_part(item['host'])}-{suffix}"
    proxy = {
        "name": name,
        "type": "openvpn",
        "server": parsed["server"],
        "port": parsed["port"],
        "proto": "tcp",
        "udp": True,
        "username": "vpn",
        "password": "vpn",
        "cipher": parsed["cipher"],
        "data-ciphers": [parsed["cipher"]],
        "data-ciphers-fallback": parsed["cipher"],
        "auth": parsed["auth"],
        "comp-lzo": "no",
        "mtu": 1280,
        "handshake-timeout": 30,
        "ping": 10,
        "ping-restart": 60,
        "remote-dns-resolve": True,
        "dns": ["8.8.8.8", "1.1.1.1"],
        "ca": parsed["ca"],
    }
    if parsed["cert"]:
        proxy["cert"] = parsed["cert"]
    if parsed["key"]:
        proxy["key"] = parsed["key"]
    return proxy


def parse_ovpn_text(cfg):
    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    proto = re.search(r"^proto\s+([A-Za-z0-9-]+)", cfg, re.M)
    cipher = re.search(r"^cipher\s+(\S+)", cfg, re.M)
    auth = re.search(r"^auth\s+(\S+)", cfg, re.M)
    data_ciphers = re.search(r"^(?:data-ciphers|ncp-ciphers)\s+(\S+)", cfg, re.M)
    return {
        "server": remote.group(1) if remote else None,
        "port": int(remote.group(2)) if remote else None,
        "proto": proto.group(1).lower() if proto else None,
        "cipher": cipher.group(1) if cipher else "AES-128-CBC",
        "auth": auth.group(1).upper() if auth else "SHA1",
        "data_ciphers": data_ciphers.group(1).split(":") if data_ciphers else None,
        "ca": block(cfg, "ca"),
        "cert": block(cfg, "cert"),
        "key": block(cfg, "key"),
        "tls_auth": block(cfg, "tls-auth"),
        "tls_crypt": block(cfg, "tls-crypt"),
    }


def fetch_pvl():
    last_exc = None
    for _ in range(3):
        try:
            req = urllib.request.Request(
                PVL_DATA,
                headers={"User-Agent": "Mozilla/5.0",
                         "X-Requested-With": "XMLHttpRequest"},
            )
            with urllib.request.urlopen(req, timeout=90) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001 - retry truncated reads
            last_exc = exc
    raise last_exc


def download_pvl_ovpn(server_id):
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    headers = {"User-Agent": "Mozilla/5.0"}
    page = f"https://publicvpnlist.com/download/{server_id}/"
    opener.open(urllib.request.Request(page, headers=headers), timeout=30).read()
    req = urllib.request.Request(
        "https://publicvpnlist.com/get_token.php",
        data=urllib.parse.urlencode({"id": server_id}).encode(),
        headers={**headers, "X-Requested-With": "XMLHttpRequest",
                 "Accept": "application/json", "Referer": page},
    )
    payload = json.loads(opener.open(req, timeout=30).read().decode("utf-8", "replace"))
    url = payload.get("url")
    if not url:
        raise ValueError("config not available")
    return opener.open(
        urllib.request.Request("https://publicvpnlist.com" + url, headers=headers),
        timeout=30,
    ).read().decode("utf-8", "replace")


def pvl_stable(row, country=None):
    """Stability gate for PublicVPNList rows: measured speed, RTT, recency."""
    if (row.get("checkerMeasuredThroughputMbps") or 0) < PVL_MIN_MBPS_THIN.get(country, PVL_MIN_MBPS):
        return False
    rtt = row.get("checkerMeasuredTunnelRttMs")
    if rtt is not None and rtt > PVL_MAX_RTT_MS:
        return False
    last = row.get("lastSuccessAt") or ""
    try:
        ts = time.mktime(time.strptime(last, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
    except (ValueError, OverflowError):
        return False
    return time.time() - ts <= PVL_MAX_AGE_H * 3600


def pvl_proxies(country, dataset, cache, limit=15):
    rows = [row for row in dataset
            if row.get("country") == PVL_COUNTRIES[country]
            and row.get("active") and row.get("proto") == "tcp" and row.get("ip")
            and pvl_stable(row, country)]
    rows.sort(key=lambda row: -(row.get("checkerMeasuredThroughputMbps") or 0))
    seen, pool = set(), []
    for row in rows:
        if row["ip"] in seen:
            continue
        seen.add(row["ip"])
        pool.append(row)
        if len(pool) >= 60:
            break
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        results = dict(executor.map(lambda ip: check_purity(ip, cache),
                                    [row["ip"] for row in pool]))
    # Normalize measured Mbps to bps so PVL entries sort comparably
    # against VPN Gate advertised speed (also bps) in mixed pools.
    pure = [(results[row["ip"]]["risk"],
             -int((row.get("checkerMeasuredThroughputMbps") or 0) * 1_000_000), row)
            for row in pool if results.get(row["ip"])]
    pure.sort(key=lambda entry: (entry[1], entry[0]))  # fast first, purity gate already applied
    out = []
    for risk, neg_speed, row in pure:
        if len(out) >= limit:
            break
        try:
            parsed = parse_ovpn_text(download_pvl_ovpn(row["id"]))
        except Exception:  # noqa: BLE001 - skip unavailable configs
            continue
        if parsed["server"] != row["ip"] or not parsed["ca"]:
            continue
        if not (parsed["proto"] or "").startswith("tcp"):
            continue
        item = {"parsed": parsed, "ip": row["ip"], "host": f"pvl{row['id']}",
                "score": int((row.get("checkerMeasuredThroughputMbps") or 0) * 1000)}
        proxy = proxy_dict(country, item, {"risk": risk})
        if parsed["data_ciphers"]:
            proxy["data-ciphers"] = parsed["data_ciphers"]
        if parsed["tls_auth"]:
            proxy["tls-auth"] = parsed["tls_auth"]
        if parsed["tls_crypt"]:
            proxy["tls-crypt"] = parsed["tls_crypt"]
        if parsed["cert"]:
            proxy.pop("username", None)
            proxy.pop("password", None)
        out.append((risk, neg_speed, proxy))
    return out



# --- freesub-v2 candidate source (adopted 2026-12-22 for HK/TW/KR) ---
# cheshi888/freesub-v2 aggregates public subscriptions and publishes a
# residential audit with sing-box-measured exit IPs. Source labels are
# NOT trusted (sampled mislabel rate 6/10): every candidate exit IP is
# rechecked here against King's xbuding gate before publishing.
FREESUB_BASE = "https://raw.githubusercontent.com/cheshi888/freesub-v2/main/output"
FREESUB_COUNTRIES = ("HK", "TW", "KR")
FREESUB_FIELDS = {
    "ss": ("cipher", "password", "udp"),
    "trojan": ("password", "sni", "skip-cert-verify", "udp", "network",
               "ws-opts", "grpc-opts"),
    "vless": ("uuid", "tls", "servername", "flow", "client-fingerprint",
              "reality-opts", "network", "ws-opts", "grpc-opts", "udp"),
    "vmess": ("uuid", "alterId", "cipher", "tls", "servername", "network",
              "ws-opts", "grpc-opts", "udp"),
}


def freesub_proxies(cache):
    """Return {cc: [(risk, neg_speed, proxy)]} for HK/TW/KR, gate-checked."""
    import yaml
    audit = fetch(f"{FREESUB_BASE}/residential-audit.txt", 45).decode(
        "utf-8", "ignore")
    clash = yaml.safe_load(fetch(f"{FREESUB_BASE}/residential-clash.yaml", 45))
    by_endpoint = {(str(p.get("server")), int(p.get("port") or 0)): p
                   for p in (clash or {}).get("proxies") or []}
    blocks = re.findall(
        r"\[\d+\]\s+(\w{2})\b.*?exit_ip\s*:\s*(\S+).*?"
        r"server\s*:\s*(\S+):(\d+)\s*\((\w+)\)",
        audit, re.S)
    out = {cc: [] for cc in FREESUB_COUNTRIES}
    seen_exit = set()
    for cc, exit_ip, server, port, proto in blocks:
        if cc not in FREESUB_COUNTRIES or exit_ip in seen_exit:
            continue
        node = by_endpoint.get((server, int(port)))
        if not node or node.get("type") not in FREESUB_FIELDS:
            continue
        seen_exit.add(exit_ip)
        _, purity = check_purity(exit_ip, cache)
        if not purity:
            print(f"FREESUB {cc} exit {exit_ip}: rejected by xbuding gate")
            continue
        proxy = {"name": "", "type": node["type"],
                 "server": server, "port": int(port)}
        for field in FREESUB_FIELDS[node["type"]]:
            if field in node:
                proxy[field] = node[field]
        proxy.setdefault("udp", True)
        suffix = hashlib.sha1(f"{server}|{port}|{exit_ip}".encode()).hexdigest()[:4]
        # Checked exit IP encoded in the name so revalidate_previous can
        # recheck purity of the exit, not the (possibly CDN) entry.
        proxy["name"] = (f"{cc}纯净{100 - purity['risk']}-freesub-{suffix}"
                         f"-x{exit_ip.replace('.', '-')}")
        # Rank freesub like a 5 Mbps measured node: below fast VG/PVL
        # pools, above thin-pool leftovers.
        out[cc].append((purity["risk"], -5_000_000, proxy))
        print(f"FREESUB {cc} exit {exit_ip}: risk={purity['risk']} accepted")
    return out


# --- solproxy + monosans candidate sources (adopted 2026-12-27) ---
# Public HTTP/SOCKS5 proxy lists with measured exit IPs. Source labels
# are NOT trusted: every candidate exit IP is rechecked here against
# King's xbuding gate before publishing. These are open proxies run by
# strangers, so they are published ONLY as landing nodes behind the
# front layer (same as every pool here), never as a direct exit.
SOLPROXY_URL = ("https://raw.githubusercontent.com/solproxy/"
                "sol-free-proxy-list/main/proxies.json")
MONOSANS_URL = ("https://raw.githubusercontent.com/monosans/"
                "proxy-list/main/proxies.json")
PUBLIC_MAX_LATENCY_MS = 2500
PUBLIC_MIN_SPEED_KBS = 20
# Cap gate checks per country (fastest first) so the hourly run stays
# bounded even when a source lists hundreds of rows for one country.
PUBLIC_PER_COUNTRY_CAP = 30


def pool_key(country):
    """Map an exit country to its pool: own pool, SEA, MISC, or None."""
    if country in COUNTRIES:
        return country
    if country in SEA_COUNTRIES:
        return "SEA"
    if country in MISC_COUNTRIES:
        return "MISC"
    return None


def _num(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _public_candidate(source, country, server, port, proto, exit_ip,
                      latency_ms, neg_speed, username=None, password=None):
    pool = pool_key(country or "")
    port = _num(port)
    if not pool or not server or not port or not 1 <= port <= 65535:
        return None
    if not re.fullmatch(r"[A-Za-z0-9._-]+", str(server)):
        return None
    try:
        ipaddress.ip_address(exit_ip or "")
    except ValueError:
        return None
    return {"source": source, "country": country, "pool": pool,
            "server": str(server), "port": int(port), "proto": proto,
            "exit_ip": exit_ip, "latency_ms": latency_ms,
            "neg_speed": neg_speed,
            "username": username, "password": password}


def solproxy_candidates():
    payload = json.loads(fetch(SOLPROXY_URL, 45).decode("utf-8", "replace"))
    rows = payload.get("proxies") if isinstance(payload, dict) else payload
    out = []
    for row in rows or []:
        # Only the source's residential label is even a candidate;
        # datacenter/mobile rows never reach the purity gate.
        if row.get("type") != "residential":
            continue
        proto = {"http": "http", "https": "http",
                 "socks5": "socks5"}.get(str(row.get("protocol")).lower())
        latency = _num(row.get("latency_ms"))
        speed_kbs = _num(row.get("speed_kbs"))
        if not proto or latency is None or latency > PUBLIC_MAX_LATENCY_MS:
            continue
        if speed_kbs is None or speed_kbs < PUBLIC_MIN_SPEED_KBS:
            continue
        # Rank by measured speed (KB/s -> bps), capped at 2 Mbps so
        # these always sort below fast VPN Gate / PublicVPNList nodes.
        neg_speed = -min(int(speed_kbs * 8000), 2_000_000)
        cand = _public_candidate("sol", row.get("country"), row.get("ip"),
                                 row.get("port"), proto, row.get("exit_ip"),
                                 latency, neg_speed)
        if cand:
            out.append(cand)
    return out


def monosans_candidates():
    rows = json.loads(fetch(MONOSANS_URL, 45).decode("utf-8", "replace"))
    out = []
    for row in rows or []:
        proto = str(row.get("protocol")).lower()
        if proto not in ("http", "socks5"):  # Mihomo has no socks4 type
            continue
        timeout = _num(row.get("timeout"))
        if timeout is None or timeout * 1000 > PUBLIC_MAX_LATENCY_MS:
            continue
        geo = row.get("geolocation") or {}
        country = ((geo.get("country") or {}).get("iso_code")
                   or (geo.get("registered_country") or {}).get("iso_code"))
        # No speed measurement: rank by check latency, always below
        # 1 Mbps so fast VPN Gate / PublicVPNList nodes stay ahead.
        neg_speed = -1_000_000 + int(timeout * 1000)
        username = row.get("username")
        password = row.get("password")
        if str(username) in ("None", "", "null"):
            username = password = None
        cand = _public_candidate("mono", country, row.get("host"),
                                 row.get("port"), proto, row.get("exit_ip"),
                                 timeout * 1000, neg_speed,
                                 username, password)
        if cand:
            out.append(cand)
    return out


def public_proxies(cache):
    """Return {pool: [(risk, neg_speed, proxy)]} gate-checked, deduped."""
    candidates = []
    for name, loader in (("solproxy", solproxy_candidates),
                         ("monosans", monosans_candidates)):
        try:
            loaded = loader()
            print(f"{name}: candidates={len(loaded)}")
            candidates.extend(loaded)
        except Exception as exc:  # noqa: BLE001 - each source best-effort
            print(f"{name} failed ({exc}); continuing without it",
                  file=sys.stderr)
    # Fastest first per country, capped; solproxy wins exit-IP ties
    # because it carries a residential label and a speed measurement.
    candidates.sort(key=lambda c: (0 if c["source"] == "sol" else 1,
                                   c["latency_ms"]))
    per_country, seen_exit, pool_candidates = {}, set(), []
    for cand in candidates:
        if cand["exit_ip"] in seen_exit:
            continue
        if per_country.get(cand["country"], 0) >= PUBLIC_PER_COUNTRY_CAP:
            continue
        seen_exit.add(cand["exit_ip"])
        per_country[cand["country"]] = per_country.get(cand["country"], 0) + 1
        pool_candidates.append(cand)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        results = dict(executor.map(lambda ip: check_purity(ip, cache),
                                    [c["exit_ip"] for c in pool_candidates]))
    out = {}
    for cand in pool_candidates:
        purity = results.get(cand["exit_ip"])
        if not purity:
            continue
        proxy = {"name": "", "type": cand["proto"],
                 "server": cand["server"], "port": cand["port"]}
        if cand["proto"] == "socks5":
            proxy["udp"] = True
        if cand["username"]:
            proxy["username"] = cand["username"]
            proxy["password"] = cand["password"]
        suffix = hashlib.sha1(
            f"{cand['server']}|{cand['port']}|{cand['exit_ip']}".encode()
        ).hexdigest()[:4]
        # Checked exit IP encoded in the name so revalidate_previous can
        # recheck purity of the exit, not the proxy entry point.
        proxy["name"] = (f"{cand['country']}纯净{100 - purity['risk']}-"
                         f"{cand['source']}-{suffix}"
                         f"-x{cand['exit_ip'].replace('.', '-')}")
        out.setdefault(cand["pool"], []).append(
            (purity["risk"], cand["neg_speed"], proxy))
    for pool in sorted(out):
        print(f"public {pool}: pure={len(out[pool])}")
    return out


def exit_of(proxy):
    """Purity-checked exit IP of a published proxy (name suffix or server)."""
    match = re.search(r"-x(\d+-\d+-\d+-\d+)$", proxy.get("name") or "")
    return match.group(1).replace("-", ".") if match else proxy.get("server")


def merge_extra(pure, extra):
    """Append extra entries whose checked exit IP is not already pooled."""
    seen = {exit_of(entry[2]) for entry in pure}
    for entry in extra:
        exit_ip = exit_of(entry[2])
        if exit_ip not in seen:
            seen.add(exit_ip)
            pure.append(entry)


def revalidate_previous(path, cache):
    """Fresh purity re-check of a kept pool; drop nodes that turned dirty.

    Returns (proxies, risks). Empty list means the old pool is fully
    stale/impure and must be overwritten empty rather than kept.
    """
    if not os.path.exists(path):
        return [], []
    try:
        import yaml
        old = yaml.safe_load(open(path, encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        return [], []
    proxies = old.get("proxies") or []

    def checked_ip(p):
        m = re.search(r"-x(\d+-\d+-\d+-\d+)$", p.get("name") or "")
        return m.group(1).replace("-", ".") if m else p.get("server")

    ips = [checked_ip(p) for p in proxies if p.get("server")]
    for ip in ips:
        cache.pop(ip, None)  # force fresh check, ignore CACHE_TTL
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        results = dict(executor.map(lambda ip: check_purity(ip, cache), ips))
    kept, risks = [], []
    for proxy in proxies:
        purity = results.get(checked_ip(proxy))
        if purity:
            kept.append(proxy)
            risks.append(purity["risk"])
    return kept, risks


def dump_provider(path, proxies, meta):
    try:
        import yaml
    except ImportError as exc:
        raise SystemExit("PyYAML is required: pip install pyyaml") from exc
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(
            "# Auto-generated pure residential pool. "
            f"country={meta['country']} nodes={len(proxies)} "
            f"source={meta['source']} generated_at={meta['generated_at']}\n"
        )
        yaml.safe_dump({"proxies": proxies}, handle, allow_unicode=True,
                       sort_keys=False, width=1000)
    os.replace(tmp, path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default="dist")
    parser.add_argument("--cache", default=".purity-cache.json")
    parser.add_argument("--csv", help="local VPN Gate CSV snapshot instead of fetching")
    parser.add_argument("--max-per-country", type=int, default=20)
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    cache = {}
    if os.path.exists(args.cache):
        try:
            cache = json.load(open(args.cache, encoding="utf-8"))
        except Exception:  # noqa: BLE001
            cache = {}

    if args.csv:
        text = open(args.csv, encoding="utf-8", errors="replace").read()
        fetched_at, source = None, "local-csv"
    else:
        text, fetched_at, source = fetch_csv()
    rows = parse_rows(text)
    if not rows:
        raise SystemExit("empty VPN Gate list; keeping previous provider files")

    try:
        pvl_dataset = fetch_pvl()
        print(f"publicvpnlist rows={len(pvl_dataset)}")
    except Exception as exc:  # noqa: BLE001 - second source is best-effort
        print(f"publicvpnlist failed ({exc}); VPN Gate only", file=sys.stderr)
        pvl_dataset = []

    try:
        freesub = freesub_proxies(cache)
    except Exception as exc:  # noqa: BLE001 - third source is best-effort
        print(f"freesub failed ({exc}); continuing without it", file=sys.stderr)
        freesub = {}

    try:
        public = public_proxies(cache)
    except Exception as exc:  # noqa: BLE001 - public sources best-effort
        print(f"public sources failed ({exc}); continuing without them",
              file=sys.stderr)
        public = {}

    generated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    status = {"generated_at": generated_at, "source": source,
              "source_fetched_at": fetched_at, "max_risk": MAX_RISK,
              "public_sources": {pool: len(entries)
                                 for pool, entries in sorted(public.items())},
              "countries": {}}
    any_written = False

    for country in COUNTRIES:
        pool = candidates(rows, country)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            results = dict(executor.map(lambda ip: check_purity(ip, cache),
                                        [item["ip"] for item in pool]))
        pure = []
        for item in pool:
            purity = results.get(item["ip"])
            if purity:
                pure.append((purity["risk"], -item["speed"], proxy_dict(country, item, purity)))
        if pvl_dataset:
            try:
                extra = pvl_proxies(country, pvl_dataset, cache)
                known_ips = {entry[2]["server"] for entry in pure}
                pure.extend(entry for entry in extra
                            if entry[2]["server"] not in known_ips)
                print(f"{country}: publicvpnlist pure={len(extra)}")
            except Exception as exc:  # noqa: BLE001
                print(f"{country}: publicvpnlist failed ({exc})", file=sys.stderr)
        if freesub.get(country):
            known = {entry[2]["server"] for entry in pure}
            pure.extend(entry for entry in freesub[country]
                        if entry[2]["server"] not in known
                        or entry[2]["name"].rsplit("-x", 1)[-1]
                        not in {e[2]["name"].rsplit("-x", 1)[-1] for e in pure})
            print(f"{country}: freesub pure={len(freesub[country])}")
        if public.get(country):
            merge_extra(pure, public[country])
            print(f"{country}: public pure={len(public[country])}")
        pure.sort(key=lambda entry: (entry[1], entry[0]))  # fast first, purity gate already applied
        proxies = [entry[2] for entry in pure[: args.max_per_country]]
        path = os.path.join(args.out_dir, f"{country.lower()}.yaml")
        written = False
        revalidated = False
        risks = [entry[0] for entry in pure[: args.max_per_country]]
        if not proxies:
            proxies, risks = revalidate_previous(path, cache)
            revalidated = True
        if proxies or revalidated:
            dump_provider(path, proxies, {"country": country, "source": source,
                                          "generated_at": generated_at})
            written = True
            any_written = any_written or bool(proxies)
        status["countries"][country] = {
            "candidates": len(pool),
            "pure": len(pure),
            "published": len(proxies) if written else 0,
            "kept_previous": not written,
            "revalidated_previous": revalidated,
            "risks": risks,
        }
        print(f"{country}: candidates={len(pool)} pure={len(pure)} "
              f"published={len(proxies) if written else 0} kept_previous={not written}")

    # Misc combined pool from tail countries, both sources (VPN Gate
    # volunteers appear for e.g. TW even when PVL has no stable row).
    misc = []
    for cc in MISC_COUNTRIES:
        entries = []
        pool = candidates(rows, cc)
        if pool:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
                results = dict(executor.map(lambda ip: check_purity(ip, cache),
                                            [item["ip"] for item in pool]))
            for item in pool:
                purity = results.get(item["ip"])
                if purity:
                    entries.append((purity["risk"], -item["speed"],
                                    proxy_dict(cc, item, purity)))
        if pvl_dataset:
            try:
                entries.extend(pvl_proxies(cc, pvl_dataset, cache, limit=3))
            except Exception as exc:  # noqa: BLE001
                print(f"MISC {cc}: failed ({exc})", file=sys.stderr)
        known = {entry[2]["server"] for entry in misc}
        misc.extend(e for e in entries if e[2]["server"] not in known)
        print(f"MISC {cc}: pure={len(entries)}")
    if public.get("MISC"):
        merge_extra(misc, public["MISC"])
        print(f"MISC: public pure={len(public['MISC'])}")
    misc.sort(key=lambda entry: (entry[1], entry[0]))
    misc_proxies = [entry[2] for entry in misc[:20]]
    misc_written = False
    misc_revalidated = False
    misc_risks = [entry[0] for entry in misc[:20]]
    if not misc_proxies:
        misc_proxies, misc_risks = revalidate_previous(
            os.path.join(args.out_dir, "misc.yaml"), cache)
        misc_revalidated = True
    if misc_proxies or misc_revalidated:
        dump_provider(os.path.join(args.out_dir, "misc.yaml"), misc_proxies,
                      {"country": "MISC", "source": source,
                       "generated_at": generated_at})
        misc_written = True
        any_written = any_written or bool(misc_proxies)
    status["countries"]["MISC"] = {
        "candidates": len(MISC_COUNTRIES), "pure": len(misc),
        "published": len(misc_proxies) if misc_written else 0,
        "kept_previous": not misc_written,
        "revalidated_previous": misc_revalidated,
        "risks": misc_risks,
        "members": sorted({entry[2]["name"][:2] for entry in misc}),
    }
    print(f"MISC: pure={len(misc)} published={len(misc_proxies) if misc_written else 0} kept_previous={not misc_written}")

    # Southeast Asia combined pool (thin countries; exit country varies).
    # Both sources: VPN Gate volunteers may appear for these countries
    # even though PublicVPNList currently has almost no active TCP rows.
    sea = []
    for cc in SEA_COUNTRIES:
        entries = []
        pool = candidates(rows, cc)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            results = dict(executor.map(lambda ip: check_purity(ip, cache),
                                        [item["ip"] for item in pool]))
        for item in pool:
            purity = results.get(item["ip"])
            if purity:
                entries.append((purity["risk"], -item["speed"],
                                proxy_dict(cc, item, purity)))
        if pvl_dataset:
            try:
                entries.extend(pvl_proxies(cc, pvl_dataset, cache, limit=3))
            except Exception as exc:  # noqa: BLE001
                print(f"SEA {cc}: failed ({exc})", file=sys.stderr)
        known = {entry[2]["server"] for entry in sea}
        sea.extend(e for e in entries if e[2]["server"] not in known)
        print(f"SEA {cc}: pure={len(entries)}")
    if public.get("SEA"):
        merge_extra(sea, public["SEA"])
        print(f"SEA: public pure={len(public['SEA'])}")
    sea.sort(key=lambda entry: (entry[1], entry[0]))
    sea_proxies = [entry[2] for entry in sea[:20]]
    sea_written = False
    sea_revalidated = False
    sea_risks = [entry[0] for entry in sea[:20]]
    if not sea_proxies:
        sea_proxies, sea_risks = revalidate_previous(
            os.path.join(args.out_dir, "sea.yaml"), cache)
        sea_revalidated = True
    if sea_proxies or sea_revalidated:
        dump_provider(os.path.join(args.out_dir, "sea.yaml"), sea_proxies,
                      {"country": "SEA", "source": source,
                       "generated_at": generated_at})
        sea_written = True
        any_written = any_written or bool(sea_proxies)
    status["countries"]["SEA"] = {
        "candidates": len(SEA_COUNTRIES), "pure": len(sea),
        "published": len(sea_proxies) if sea_written else 0,
        "kept_previous": not sea_written,
        "revalidated_previous": sea_revalidated,
        "risks": sea_risks,
        "members": sorted({entry[2]["name"][:2] for entry in sea}),
    }
    print(f"SEA: pure={len(sea)} published={len(sea_proxies) if sea_written else 0} kept_previous={not sea_written}")

    with open(args.cache, "w", encoding="utf-8") as handle:
        json.dump(cache, handle)
    with open(os.path.join(args.out_dir, "status.json"), "w", encoding="utf-8") as handle:
        json.dump(status, handle, ensure_ascii=False, indent=2)
        handle.write("\n")

    jp = status["countries"]["JP"]["published"]
    kr = status["countries"]["KR"]["published"]
    if not any_written or (jp == 0 and kr == 0):
        raise SystemExit("no JP/KR pure pool generated; previous files kept")
    print(json.dumps(status, ensure_ascii=False))


if __name__ == "__main__":
    main()
