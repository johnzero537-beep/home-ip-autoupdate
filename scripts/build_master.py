#!/usr/bin/env python3
"""Build King's one-time-import dual-source auto-updating master config.

The output contains the airport subscription URL and Worker token, so it
is written mode 0600 and must never be committed to the public repo.
"""
import argparse
import copy
import os
import urllib.parse

import yaml

COUNTRIES = (
    ("KR", "落地-韩国"),
    ("US", "落地-美国"),
    ("JP", "落地-日本"),
    ("RU", "落地-俄罗斯"),
    ("GB", "落地-英国"),
    ("FR", "落地-法国"),
    ("MISC", "落地-其他国家合集"),
)


def landing_provider(url, path, prefix, interval, fetch_proxy):
    return {
        "type": "http",
        "url": url,
        "interval": interval,
        "path": path,
        # Fetch through the front group: workers.dev / raw.githubusercontent
        # DNS may be polluted or blocked on the phone's direct connection.
        "proxy": fetch_proxy,
        "override": {
            "dialer-proxy": "前置组",
            "udp": True,
            "additional-prefix": prefix,
        },
        "health-check": {
            "enable": True,
            "url": "https://www.gstatic.com/generate_204",
            "expected-status": 204,
            "interval": 60,
            "timeout": 20000,
            "lazy": False,
        },
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--current", required=True, help="current finished jp-kr-home.yaml")
    parser.add_argument("--worker-base", help="https://home-ip-autoupdate.<sub>.workers.dev")
    parser.add_argument("--worker-token")
    parser.add_argument("--github-base", required=True,
                        help="https://raw.githubusercontent.com/<owner>/<repo>/main/dist")
    parser.add_argument("--out", required=True)
    parser.add_argument("--provider-proxy", default="前置组",
                        help="proxy used to fetch landing providers (tests may use DIRECT)")
    parser.add_argument("--extra-seed", help="extra seed proxies yaml (proxies: [...])")
    parser.add_argument("--drop-seed", action="append", default=[],
                        help="seed name substring to drop (dead/unstable, repeatable)")
    args = parser.parse_args()

    current = yaml.safe_load(open(args.current, encoding="utf-8"))
    front = [p for p in current["proxies"] if p["type"] != "openvpn"]
    seed = []
    seed_by_country = {cc: [] for cc, _ in COUNTRIES}
    for proxy in current["proxies"]:
        if proxy["type"] != "openvpn" or "Lexington" in proxy["name"] or any(d in proxy["name"] for d in args.drop_seed):
            continue
        item = copy.deepcopy(proxy)
        item["name"] = "已验证-" + item["name"]
        item["dialer-proxy"] = "前置组"
        seed.append(item)
        seed_by_country[item["name"][4:6]].append(item["name"])
    if args.extra_seed:
        extra = yaml.safe_load(open(args.extra_seed, encoding="utf-8"))["proxies"]
        for proxy in extra:
            if any(d in proxy["name"] for d in args.drop_seed):
                continue
            item = copy.deepcopy(proxy)
            item["name"] = "已验证-" + item["name"]
            item["dialer-proxy"] = "前置组"
            seed.append(item)
            seed_by_country[item["name"][4:6]].append(item["name"])

    providers = {"airport": copy.deepcopy(current["proxy-providers"]["airport"])}
    providers["airport"]["interval"] = 3600
    worker_base = args.worker_base.rstrip("/") if args.worker_base else None
    github_base = args.github_base.rstrip("/")
    for cc, _ in COUNTRIES:
        if worker_base and cc != "MISC":
            token = urllib.parse.quote(args.worker_token or "", safe="")
            providers[f"worker-{cc.lower()}"] = landing_provider(
                f"{worker_base}/sub?cc={cc}&n=30&token={token}",
                f"./worker-{cc.lower()}.yaml", "W-", 1800, args.provider_proxy,
            )
        providers[f"github-{cc.lower()}"] = landing_provider(
            f"{github_base}/{cc.lower()}.yaml",
            f"./github-{cc.lower()}.yaml", "G-", 3600, args.provider_proxy,
        )

    groups = [{
        "name": "前置组",
        "type": "url-test",
        "proxies": [p["name"] for p in front],
        "use": ["airport"],
        "url": "https://www.gstatic.com/generate_204",
        "expected-status": 204,
        "interval": 60,
        "timeout": 10000,
        "tolerance": 80,
        "lazy": False,
    }]
    for cc, group_name in COUNTRIES:
        groups.append({
            "name": group_name,
            "type": "url-test",
            "proxies": seed_by_country[cc],
            "use": ([f"worker-{cc.lower()}"] if worker_base and cc != "MISC" else [])
            + [f"github-{cc.lower()}"],
            "url": "https://www.gstatic.com/generate_204",
            "expected-status": 204,
            "interval": 60,
            "timeout": 20000,
            "tolerance": 300,
            "lazy": False,
        })
    groups.append({
        "name": "落地组",
        "type": "select",
        "proxies": [name for _, name in COUNTRIES]
        + [p["name"] for p in seed]
        + ["前置组"],
    })

    cfg = {
        "mixed-port": 7890,
        "unified-delay": True,
        "tcp-concurrent": True,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "dns": copy.deepcopy(current["dns"]),
        "proxy-providers": providers,
        "proxies": front + seed,
        "proxy-groups": groups,
        "sniffer": copy.deepcopy(current["sniffer"]),
        "rules": ["MATCH,落地组"],
    }

    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(
            "# 双数据源自动更新家宽配置：只导入一次。\n"
            "# 前置机场每小时更新；落地韩国/美国/日本/俄罗斯/英国/法国/其他国家合集由\n"
            "# 与 GitHub Actions（每小时）双源自动补充纯净家庭 IP 节点。\n"
        )
        yaml.safe_dump(cfg, handle, allow_unicode=True, sort_keys=False, width=1000)
    os.chmod(args.out, 0o600)
    print(f"wrote {args.out}: front={len(front)} seed={len(seed)} providers={len(providers)}")


if __name__ == "__main__":
    main()
