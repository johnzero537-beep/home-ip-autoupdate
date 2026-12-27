#!/usr/bin/env python3
"""Validate generated Mihomo provider files before publishing."""
import sys

import yaml

REQUIRED = ("name", "type", "server", "port")
# freesub-v2 candidates are ss/trojan/vless/vmess, not OpenVPN; each
# type must carry its own credential field. solproxy/monosans public
# landing nodes are plain http/socks5 with no required credential.
CREDENTIAL = {"openvpn": ("proto", "ca"), "ss": ("cipher", "password"),
              "trojan": ("password",), "vless": ("uuid",),
              "vmess": ("uuid",), "http": (), "socks5": ()}


def main(paths):
    if not paths:
        raise SystemExit("usage: validate.py <provider.yaml> [...]")
    for path in paths:
        data = yaml.safe_load(open(path, encoding="utf-8"))
        proxies = (data or {}).get("proxies")
        if not isinstance(proxies, list) or not proxies:
            raise SystemExit(f"{path}: no proxies")
        names = set()
        for proxy in proxies:
            for field in REQUIRED:
                if not proxy.get(field):
                    raise SystemExit(f"{path}: {proxy.get('name')} missing {field}")
            if proxy["type"] not in CREDENTIAL:
                raise SystemExit(f"{path}: {proxy['name']} unknown type {proxy['type']}")
            for field in CREDENTIAL[proxy["type"]]:
                if not proxy.get(field):
                    raise SystemExit(f"{path}: {proxy['name']} missing {field}")
            if proxy["type"] == "openvpn" and proxy["proto"] != "tcp":
                raise SystemExit(f"{path}: {proxy['name']} is not TCP OpenVPN")
            if proxy["name"] in names:
                raise SystemExit(f"{path}: duplicate name {proxy['name']}")
            names.add(proxy["name"])
        print(f"{path}: {len(proxies)} proxies OK")


if __name__ == "__main__":
    main(sys.argv[1:])
