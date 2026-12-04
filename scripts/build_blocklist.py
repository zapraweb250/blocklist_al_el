#!/usr/bin/env python3
import re
import urllib.request
from datetime import datetime, timedelta, timezone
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


def normalize_token(tok: str) -> Optional[str]:
    d = tok.strip().strip('"').strip("'").strip("(),").strip(".").lower()
    if not d or d in {"localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback"}:
        return None
    if d.startswith("domains_to_clean="):
        return None
    return d if DOMAIN_RE.match(d) else None


def extract_domains(raw: str) -> list:
    line = raw.split("#", 1)[0].strip()
    if not line or line in {"(", ")"}:
        return []
    parts = line.split()
    if len(parts) >= 2 and parts[0] in {"0.0.0.0", "127.0.0.1", "::1"}:
        d = normalize_token(parts[1])
        return [d] if d else []
    found = []
    for tok in parts:
        d = normalize_token(tok)
        if d:
            found.append(d)
    return found


def clean_domain(raw: str) -> Optional[str]:
    found = extract_domains(raw)
    return found[0] if found else None


def read_lines(path: Path) -> list:
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def fetch_url(url: str) -> list:
    req = urllib.request.Request(url, headers={"User-Agent": "custom-dns-blocklist/1.4"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="ignore").splitlines()


def load_allowlist() -> set:
    allow = set()
    for line in read_lines(SOURCES_DIR / "allowlist.txt"):
        d = clean_domain(line)
        if d:
            allow.add(d)
    return allow


def write_outputs(prefix: str, domains: set, skipped: int) -> None:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    ordered = sorted(domains)
    now_u = datetime.now(timezone.utc)
    stamp = f"{now_u.astimezone(timezone(timedelta(hours=7))).strftime('%Y-%m-%d %H:%M:%S WIB')} ({now_u.strftime('%Y-%m-%d %H:%M:%S UTC')})"

    domains_path = DIST_DIR / f"domains-{prefix}.txt"
    hosts_path = DIST_DIR / f"hosts-{prefix}"

    header = [
        f"# Title: Blocklist Al El ({prefix})",
        "# Author / Credit: Fajar Firdaus (https://zapsquad.my.id/)",
        "# Repository: https://github.com/zapraweb250/blocklist_al_el",
        f"# Last Updated: {stamp}",
        f"# Total domains: {len(ordered)}",
        f"# Skipped (allowlist/safe): {skipped}",
        "",
    ]
    domains_path.write_text("\n".join(header + ordered) + "\n", encoding="utf-8")
    hosts_lines = header + [f"0.0.0.0 {d}" for d in ordered]
    hosts_path.write_text("\n".join(hosts_lines) + "\n", encoding="utf-8")
    pihole_path = DIST_DIR / f"pihole-{prefix}.txt"
    pihole_header = [
        f"# Title: Blocklist Al El - Pi-hole ({prefix})",
        "# Author / Credit: Fajar Firdaus (https://zapsquad.my.id/)",
        "# Repository: https://github.com/zapraweb250/blocklist_al_el",
        f"# Last Updated: {stamp}",
        f"# Total domains: {len(ordered)}",
        f"# Skipped (allowlist/safe): {skipped}",
        "",
    ]
    pihole_path.write_text("\n".join(pihole_header + [f"0.0.0.0 {d}" for d in ordered]) + "\n", encoding="utf-8")
    print(f"[SAVE] dist/domains-{prefix}.txt, dist/hosts-{prefix}, dist/pihole-{prefix}.txt ({len(ordered)} domain)")


def collect_from_sources(url_files: list, allowlist: set) -> tuple:
    domains, skipped = set(), 0
    for line in read_lines(SOURCES_DIR / "custom-block.txt"):
        for d in extract_domains(line):
            if is_protected(d, allowlist):
                skipped += 1
            else:
                domains.add(d)
    for ufile in url_files:
        for raw_url in read_lines(ufile):
            u = raw_url.split("#", 1)[0].strip()
            if not u:
                continue
            before = len(domains)
            try:
                for raw_line in fetch_url(u):
                    for d in extract_domains(raw_line):
                        if is_protected(d, allowlist):
                            skipped += 1
                        else:
                            domains.add(d)
                added = len(domains) - before
                print(f"[OK] {ufile.name} -> {u} (+{added} domain unik)")
            except Exception as exc:
                print(f"[WARN] {ufile.name} -> {u} gagal: {exc}")
    return domains, skipped


def main() -> None:
    allowlist = load_allowlist()

    core_domains, core_skipped = collect_from_sources([SOURCES_DIR / "upstream-urls.txt"], allowlist)
    if len(core_domains) < MIN_DOMAINS_CORE:
        raise SystemExit(f"Domain core terlalu sedikit ({len(core_domains)}), batalkan tulis.")
    write_outputs("core", core_domains, core_skipped)

    full_domains, full_skipped = collect_from_sources(
        [SOURCES_DIR / "upstream-urls.txt", SOURCES_DIR / "upstream-urls.local.txt"],
        allowlist,
    )
    if len(full_domains) < MIN_DOMAINS_FULL:
        raise SystemExit(f"Domain full terlalu sedikit ({len(full_domains)}), batalkan tulis.")
    write_outputs("full", full_domains, full_skipped)


if __name__ == "__main__":
    main()
