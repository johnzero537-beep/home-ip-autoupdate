#!/usr/bin/env python3
"""Validate generated Mihomo provider files before publishing."""
import sys

import yaml

REQUIRED = ("name", "type", "server", "port", "proto", "ca")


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
            if proxy["type"] != "openvpn" or proxy["proto"] != "tcp":
                raise SystemExit(f"{path}: {proxy['name']} is not TCP OpenVPN")
            if proxy["name"] in names:
                raise SystemExit(f"{path}: duplicate name {proxy['name']}")
            names.add(proxy["name"])
        print(f"{path}: {len(proxies)} proxies OK")


if __name__ == "__main__":
    main(sys.argv[1:])
