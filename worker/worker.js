// Pure-residential VPN Gate provider generator for Mihomo.
//
// Gate: ip.xbuding.com risk <= 36%, residential/ISP type, never
// Mobile/Hosting/IDC/Business/Education, TCP only, no public-vpn relays,
// and the OpenVPN remote must equal the purity-checked IP.
// Set the SUB_TOKEN secret before deployment; /sub and /status require it.

const MAX_RISK = 36;
const UPSTREAM_TTL_MS = 120_000;
const PURITY_TTL_MS = 6 * 3600_000;
const MAX_UNCACHED_CHECKS = 40;
const MIRROR_MANIFEST =
  "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/latest.json";
const OFFICIAL_CSV = "https://www.vpngate.net/api/iphone/";

let upstreamCache = null; // {at, text, source}
const purityCache = new Map(); // ip -> {at, result|null}

function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          quoted = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      quoted = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\n") {
      row.push(field.replace(/\r$/, ""));
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }
  if (field || row.length) {
    row.push(field.replace(/\r$/, ""));
    rows.push(row);
  }
  const lines = rows.filter(
    (r) => r.length > 1 && !r[0].startsWith("*") && r.some((v) => v !== "")
  );
  if (!lines.length) return [];
  const header = lines[0].map((h) => h.replace(/^#/, "").trim());
  return lines.slice(1).map((values) => {
    const obj = {};
    header.forEach((key, idx) => {
      obj[key] = values[idx] ?? "";
    });
    return obj;
  });
}

function block(cfg, tag) {
  const match = cfg.match(new RegExp(`<${tag}>\\s*([\\s\\S]*?)\\s*</${tag}>`));
  return match ? match[1].trim() : null;
}

function parseOvpn(encoded) {
  const cfg = atob(String(encoded).replace(/\s+/g, ""));
  const remote = cfg.match(/^remote\s+(\S+)\s+(\d+)/m);
  const proto = cfg.match(/^proto\s+([A-Za-z0-9-]+)/m);
  const cipher = cfg.match(/^cipher\s+(\S+)/m);
  const auth = cfg.match(/^auth\s+(\S+)/m);
  return {
    server: remote ? remote[1] : null,
    port: remote ? Number(remote[2]) : null,
    proto: proto ? proto[1].toLowerCase() : null,
    cipher: cipher ? cipher[1] : "AES-128-CBC",
    auth: auth ? auth[1].toUpperCase() : "SHA1",
    ca: block(cfg, "ca"),
    cert: block(cfg, "cert"),
    key: block(cfg, "key"),
  };
}

function cleanPart(value, limit = 24) {
  const cleaned = String(value || "")
    .replace(/[^A-Za-z0-9._-]/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/^[-._]+|[-._]+$/g, "")
    .slice(0, limit)
    .replace(/^[-._]+|[-._]+$/g, "");
  return cleaned || "node";
}

async function sha1Hex(text) {
  const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function fetchUpstream() {
  if (upstreamCache && Date.now() - upstreamCache.at < UPSTREAM_TTL_MS) {
    return upstreamCache;
  }
  let text = null;
  let source = null;
  try {
    const manifestResp = await fetch(MIRROR_MANIFEST, {
      headers: { "User-Agent": "home-ip-autoupdate/1.0" },
    });
    if (!manifestResp.ok) throw new Error(`manifest ${manifestResp.status}`);
    const manifest = await manifestResp.json();
    const commit = manifest.data_commit;
    const expected = manifest.files["data/vpngate.csv"].sha256;
    const csvResp = await fetch(
      `https://gcore.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@${commit}/data/vpngate.csv`,
      { headers: { "User-Agent": "home-ip-autoupdate/1.0" } }
    );
    if (!csvResp.ok) throw new Error(`mirror csv ${csvResp.status}`);
    const buffer = await csvResp.arrayBuffer();
    if ((await sha256Hex(buffer)) !== expected) throw new Error("mirror sha256 mismatch");
    text = new TextDecoder().decode(buffer);
    source = "github-mirror";
  } catch (_) {
    const resp = await fetch(OFFICIAL_CSV, {
      headers: { "User-Agent": "home-ip-autoupdate/1.0" },
    });
    if (!resp.ok) throw new Error(`vpngate ${resp.status}`);
    text = await resp.text();
    source = "vpngate-official";
  }
  upstreamCache = { at: Date.now(), text, source };
  return upstreamCache;
}

function candidates(rows, country) {
  const seen = new Set();
  const out = [];
  for (const row of rows) {
    if ((row.CountryShort || "").toUpperCase() !== country) continue;
    const host = row.HostName || "";
    const ip = row.IP || "";
    if (!host || !ip || host.startsWith("public-vpn") || seen.has(ip)) continue;
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) continue;
    let parsed;
    try {
      parsed = parseOvpn(row.OpenVPN_ConfigData_Base64);
    } catch (_) {
      continue;
    }
    if (!parsed.proto || !parsed.proto.startsWith("tcp")) continue;
    if (parsed.server !== ip || !parsed.ca) continue;
    if (!parsed.port || parsed.port < 1 || parsed.port > 65535) continue;
    if (![parsed.server, parsed.cipher, parsed.auth].every((v) => /^[A-Za-z0-9._:-]+$/.test(v))) {
      continue;
    }
    seen.add(ip);
    out.push({
      row,
      parsed,
      ip,
      host,
      score: Number(row.Score || 0),
      speed: Number(row.Speed || 0),
    });
  }
  out.sort((a, b) => b.score - a.score || b.speed - a.speed);
  return out;
}

export function parsePurity(text) {
  const riskMatch = text.match(/Risk:\s*(\d+)%/);
  const typeMatch = text.match(/Type:\s*(.+)/);
  if (!riskMatch || !typeMatch) return null;
  const risk = Number(riskMatch[1]);
  const type = typeMatch[1].trim();
  if (risk > MAX_RISK) return null;
  if (/Mobile|Hosting|IDC|Business|Education/i.test(type)) return null;
  if (!/Residential|ISP/i.test(type)) return null;
  return { risk, type };
}

async function checkPurity(ip) {
  const cached = purityCache.get(ip);
  if (cached && Date.now() - cached.at < PURITY_TTL_MS) return cached.result;
  let result = null;
  try {
    // ip.xbuding.com serves its text report to curl; browsers get HTML.
    const resp = await fetch(`https://ip.xbuding.com/ip/${ip}`, {
      headers: { "User-Agent": "curl/8.0", Accept: "text/plain" },
    });
    if (resp.ok) result = parsePurity(await resp.text());
  } catch (_) {
    result = null; // unknown purity means excluded
  }
  purityCache.set(ip, { at: Date.now(), result });
  return result;
}

async function mapConcurrent(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const idx = next++;
      results[idx] = await fn(items[idx]);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

async function generate(country, maxNodes) {
  const upstream = await fetchUpstream();
  const pool = candidates(parseCsv(upstream.text), country);
  // Stay inside the Workers free-plan subrequest budget: cached purity
  // results are free, fresh ip.xbuding checks are capped per request.
  let budget = MAX_UNCACHED_CHECKS;
  const toCheck = pool.filter((item) => {
    const cached = purityCache.get(item.ip);
    if (cached && Date.now() - cached.at < PURITY_TTL_MS) return true;
    if (budget <= 0) return false;
    budget--;
    return true;
  });
  const results = await mapConcurrent(toCheck, 8, async (item) => ({
    item,
    purity: await checkPurity(item.ip),
  }));
  const pure = results
    .filter((entry) => entry.purity)
    .sort((a, b) => a.purity.risk - b.purity.risk || b.item.score - a.item.score)
    .slice(0, maxNodes);
  const proxies = [];
  for (const { item, purity } of pure) {
    const suffix = (await sha1Hex(`${item.ip}|${item.host}`)).slice(0, 4);
    proxies.push({
      name: `${country}纯净${100 - purity.risk}-${cleanPart(item.host)}-${suffix}`,
      risk: purity.risk,
      ...item.parsed,
    });
  }
  return {
    proxies,
    candidates: pool.length,
    checked: toCheck.length,
    source: upstream.source,
  };
}

function yamlBlock(value, indent) {
  const pad = " ".repeat(indent);
  return value
    .split("\n")
    .map((line) => pad + line.trimEnd())
    .join("\n");
}

export function providerYaml(proxies, country, source) {
  const lines = [
    `# Auto-generated pure residential pool. country=${country} nodes=${proxies.length} source=${source}`,
    "proxies:",
  ];
  for (const proxy of proxies) {
    lines.push(`  - name: ${JSON.stringify(proxy.name)}`);
    lines.push("    type: openvpn");
    lines.push(`    server: ${proxy.server}`);
    lines.push(`    port: ${proxy.port}`);
    lines.push("    proto: tcp");
    lines.push("    udp: true");
    lines.push('    username: "vpn"');
    lines.push('    password: "vpn"');
    lines.push(`    cipher: ${proxy.cipher}`);
    lines.push(`    data-ciphers: [${proxy.cipher}]`);
    lines.push(`    data-ciphers-fallback: ${proxy.cipher}`);
    lines.push(`    auth: ${proxy.auth}`);
    lines.push('    comp-lzo: "no"');
    lines.push("    mtu: 1280");
    lines.push("    handshake-timeout: 30");
    lines.push("    ping: 10");
    lines.push("    ping-restart: 60");
    lines.push("    remote-dns-resolve: true");
    lines.push('    dns: ["8.8.8.8", "1.1.1.1"]');
    lines.push("    ca: |");
    lines.push(yamlBlock(proxy.ca, 6));
    if (proxy.cert) {
      lines.push("    cert: |");
      lines.push(yamlBlock(proxy.cert, 6));
    }
    if (proxy.key) {
      lines.push("    key: |");
      lines.push(yamlBlock(proxy.key, 6));
    }
  }
  return lines.join("\n") + "\n";
}

function authorized(request, url, env) {
  if (!env.SUB_TOKEN) return false; // fail closed until the secret is set
  const supplied =
    url.searchParams.get("token") ||
    (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  return supplied === env.SUB_TOKEN;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return new Response("ok\n", { headers: { "Content-Type": "text/plain" } });
    }
    if (url.pathname !== "/sub" && url.pathname !== "/status") {
      return new Response(
        "home-ip-autoupdate\n/sub?cc=JP|KR|US&n=30&token=...\n",
        { headers: { "Content-Type": "text/plain" } }
      );
    }
    if (!authorized(request, url, env)) {
      return new Response("unauthorized\n", { status: 401 });
    }
    const country = (url.searchParams.get("cc") || "JP").toUpperCase();
    if (!["JP", "KR", "US"].includes(country)) {
      return new Response("cc must be JP, KR or US\n", { status: 400 });
    }
    const maxNodes = Math.min(30, Math.max(1, Number(url.searchParams.get("n") || 30)));
    try {
      const result = await generate(country, maxNodes);
      if (url.pathname === "/status") {
        return Response.json({
          country,
          candidates: result.candidates,
          checked: result.checked,
          pure: result.proxies.length,
          risks: result.proxies.map((p) => p.risk),
          source: result.source,
          generated_at: new Date().toISOString(),
        });
      }
      if (!result.proxies.length) {
        // 502 makes Mihomo keep its previously cached provider file
        // instead of replacing a working pool with an empty one.
        return new Response("no pure residential nodes right now\n", { status: 502 });
      }
      return new Response(providerYaml(result.proxies, country, result.source), {
        headers: {
          "Content-Type": "text/yaml; charset=utf-8",
          "Cache-Control": "private, max-age=300",
          "profile-update-interval": "1",
        },
      });
    } catch (error) {
      return new Response(`generation failed: ${error.message}\n`, { status: 502 });
    }
  },
};
