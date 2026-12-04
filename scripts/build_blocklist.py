#!/usr/bin/env python3
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent
SOURCES_DIR = ROOT / "sources"
DIST_DIR = ROOT / "dist"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SAFE_SUFFIXES = (".go.id",)
MIN_DOMAINS_CORE = 100
MIN_DOMAINS_FULL = 100

def is_protected(domain: str, allowlist: set) -> bool:
    if domain in allowlist or any(domain.endswith(s) for s in SAFE_SUFFIXES):
        return True
    return any(domain.endswith(f".{a}") for a in allowlist)

def clean_domain(raw: str) -> Optional[str]:
    line = raw.split("#", 1)[0].strip().lower()
    if not line:
        return None
    parts = line.split()
    d = parts[1] if len(parts) >= 2 and parts[0] in {"0.0.0.0", "127.0.0.1", "::1"} else parts[0]
    d = d.strip(".")
    if d in {"localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback"}:
        return None
    return d if DOMAIN_RE.match(d) else None

def read_lines(path: Path) -> list:
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

def fetch_url(url: str) -> list:
    req = urllib.request.Request(url, headers={"User-Agent": "custom-dns-blocklist/1.3"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="ignore").splitlines()

def collect_from_sources(url_files: list, allowlist: set) -> tuple:
    domains, skipped = set(), 0
    for line in read_lines(SOURCES_DIR / "custom-block.txt"):
        d = clean_domain(line)
        if d:
            if is_protected(d, allowlist):
                skipped += 1
            else:
                domains.add(d)
    for ufile in url_files:
        for raw_url in read_lines(ufile):
            u = raw_url.split("#", 1)[0].strip()
            if not u:
                continue
            added = 0
            try:
                for raw_line in fetch_url(u):
                    d = clean_domain(raw_line)
                    if not d:
                        continue
                    if is_protected(d, allowlist):
                        skipped += 1
                    elif d not in domains:
                        domains.add(d)
                        added += 1
                print(f"[OK] {ufile.name} -> {u} (+{added} domain unik)")
            except Exception as exc:
                print(f"[WARN] Gagal mengambil {u}: {exc}")
    return domains, skipped

def write_outputs(prefix: str, label: str, domains_set: set, skipped: int, min_expected: int) -> None:
    if len(domains_set) < min_expected:
        print(f"[SKIP] {prefix}: jumlah domain ({len(domains_set)}) < {min_expected}")
        return
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    sorted_domains = sorted(domains_set)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    header = [f"# Custom DNS Blocklist ({label})", f"# Generated: {stamp}", f"# Total domains: {len(sorted_domains)}", f"# Skipped: {skipped}", ""]
    (DIST_DIR / f"domains-{prefix}.txt").write_text("\n".join(header + sorted_domains) + "\n", encoding="utf-8")
    (DIST_DIR / f"hosts-{prefix}").write_text("\n".join(header + [f"0.0.0.0 {d}" for d in sorted_domains]) + "\n", encoding="utf-8")
    print(f"[SAVE] dist/domains-{prefix}.txt ({len(sorted_domains)} domain)")

def main() -> None:
    allowlist = {d for line in read_lines(SOURCES_DIR / "allowlist.txt") if (d := clean_domain(line))}
    core_set, core_skip = collect_from_sources([SOURCES_DIR / "upstream-urls.txt"], allowlist)
    write_outputs("core", "Core", core_set, core_skip, MIN_DOMAINS_CORE)
    full_set, full_skip = collect_from_sources([SOURCES_DIR / "upstream-urls.txt", SOURCES_DIR / "upstream-urls.local.txt"], allowlist)
    write_outputs("full", "Full incl. local/Komdigi", full_set, full_skip, MIN_DOMAINS_FULL)

if __name__ == "__main__":
    main()
