# Blocklist Al El (`blocklist_al_el`)

Automated DNS blocklist build pipeline that aggregates domain sources, applies allowlist and safe-suffix filtering, and outputs clean domain and hosts files for DNS sinkholes and AdGuard Home.

Maintained as part of the [ZapSquad](https://zapsquad.my.id/) infrastructure & DNS tooling project.

## Output Files (`dist/`)

- `dist/domains-core.txt` — Core domain list generated from primary upstream sources (`sources/upstream-urls.txt`) and custom blocks (`sources/custom-block.txt`).
- `dist/domains-full.txt` — Extended domain list combining core sources with additional upstream lists.
- `dist/hosts-core` & `dist/hosts-full` — `0.0.0.0` hosts-formatted equivalents.

## Raw URLs for AdGuard Home

- **Core:** `https://raw.githubusercontent.com/zapraweb250/blocklist_al_el/main/dist/domains-core.txt`
- **Full:** `https://raw.githubusercontent.com/zapraweb250/blocklist_al_el/main/dist/domains-full.txt`

## False-Positive Protection & Recommendations

- **Allowlist & Safe Suffixes:** Domains listed in `sources/allowlist.txt` (including their subdomains) and `.go.id` domains are skipped during build.
- **Core vs. Full Selection:** Prefer `domains-core.txt` when running on resource-constrained DNS nodes or when already pairing with broad third-party blocklists; use `domains-full.txt` when wider blocking coverage is desired and sufficient memory is available.
- **Monitor Query Logs:** Large aggregated lists can occasionally match legitimate services—review DNS query logs after enabling and add affected root domains to `sources/allowlist.txt` if needed.
- **Keep Local/Private Feeds Out of Git:** Store private URLs or local overrides in ignored files (such as `sources/upstream-urls.local.txt`) so public repository outputs remain clean.

## Links & License

- **Website:** [https://zapsquad.my.id/](https://zapsquad.my.id/)
- **License:** Released under the [MIT License](LICENSE).

## Pi-hole Adlists

Gunakan URL raw berikut pada menu **Adlists** (Pi-hole v5) atau **Lists** (Pi-hole v6), lalu jalankan `pihole -g` (Update Gravity):

- **Pi-hole Core (Recommended):**
  `https://raw.githubusercontent.com/zapraweb250/blocklist_al_el/main/dist/pihole-core.txt`
- **Pi-hole Full (Aggressive):**
  `https://raw.githubusercontent.com/zapraweb250/blocklist_al_el/main/dist/pihole-full.txt`
