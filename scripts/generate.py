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
import urllib.request

COUNTRIES = ("JP", "KR", "US")
MAX_RISK = 36
CACHE_TTL = 6 * 3600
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
    parser.add_argument("--max-per-country", type=int, default=30)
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

    generated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    status = {"generated_at": generated_at, "source": source,
              "source_fetched_at": fetched_at, "max_risk": MAX_RISK, "countries": {}}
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
                pure.append((purity["risk"], -item["score"], proxy_dict(country, item, purity)))
        pure.sort(key=lambda entry: (entry[0], entry[1]))
        proxies = [entry[2] for entry in pure[: args.max_per_country]]
        path = os.path.join(args.out_dir, f"{country.lower()}.yaml")
        written = False
        if proxies:
            dump_provider(path, proxies, {"country": country, "source": source,
                                          "generated_at": generated_at})
            written = True
            any_written = True
        status["countries"][country] = {
            "candidates": len(pool),
            "pure": len(pure),
            "published": len(proxies) if written else 0,
            "kept_previous": not written,
            "risks": [entry[0] for entry in pure[: args.max_per_country]],
        }
        print(f"{country}: candidates={len(pool)} pure={len(pure)} "
              f"published={len(proxies) if written else 0} kept_previous={not written}")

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
