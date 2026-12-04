# Blocklist Al El (`blocklist_al_el`)

Automated DNS blocklist build pipeline generating clean domain and hosts outputs for DNS sinkholes and AdGuard Home.

## Output Files (`dist/`)

- `dist/domains-core.txt` — Core domain list built from public upstream sources (`sources/upstream-urls.txt`) and custom blocks (`sources/custom-block.txt`), filtered against `sources/allowlist.txt` and safe suffixes (`.go.id`).
- `dist/domains-full.txt` — Extended domain list combining core sources with additional upstream lists.
- `dist/hosts-core` & `dist/hosts-full` — `0.0.0.0` hosts-formatted equivalents.

## Raw URLs for AdGuard Home

- **Core:** `https://raw.githubusercontent.com/zapraweb250/blocklist_al_el/main/dist/domains-core.txt`
- **Full:** `https://raw.githubusercontent.com/zapraweb250/blocklist_al_el/main/dist/domains-full.txt`

## False-Positive Protection

Domains listed in `sources/allowlist.txt` (including their subdomains) and `.go.id` domains are automatically excluded from generated blocklists.
