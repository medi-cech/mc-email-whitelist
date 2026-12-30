# mc-email-whitelist

A small Go service that lets people request a Minecraft Java whitelist entry by **email**. It reads a mailbox over IMAPS, adds the nickname through **RCON**, and sends a **Gotify** notification with a signed link that removes the player and permanently bans the sender.

## Features

- Reads unread mail from any IMAPS server (Stalwart, Dovecot, Gmail, ...).
- The nickname must be the whole subject (or the first line of the plain-text body) and match `[A-Za-z0-9_]{3,16}`.
- Limits each sender to `MAX_PER_SENDER` successful additions (default 2).
- Only real whitelist changes are counted, audited and notified. "Already whitelisted" is ignored.
- Gotify notification with a link: **remove nickname + permanently ban sender**.
- The link is HMAC-signed and needs a POST confirmation, so link previews cannot trigger it.
- Optional sender domain allow-list and optional SPF/DKIM check.
- SQLite storage for additions, bans and the audit log.
- If RCON is down, the mail stays unread and is retried.

## How it works

```
Email -> IMAPS mailbox -> mc-email-whitelist -> RCON: whitelist add <nick>
                                   |
                                   +-> Gotify push with signed "remove + ban" link
```

## Requirements

- A Minecraft Java server with RCON enabled (`enable-rcon=true`, `rcon.port`, `rcon.password`).
- A mailbox reachable over IMAPS (port 993).
- A Gotify server and an application token.
- Docker or Podman with compose.

## Quick start

```bash
git clone https://github.com/<you>/mc-email-whitelist.git
cd mc-email-whitelist
cp .env.example .env
mkdir -p data
# edit .env
docker compose up -d --build      # or: podman-compose up -d --build
docker compose logs -f
```

Send an email whose subject is only a nickname (for example `Steve_123`) to the mailbox. Within one poll interval the player is whitelisted and Gotify notifies you.

## Configuration

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `IMAP_ADDR` | yes | | IMAPS host and port, e.g. `mail.example.com:993` |
| `IMAP_USER` / `IMAP_PASS` | yes | | Mailbox login |
| `IMAP_TLS_SKIP_VERIFY` | no | `false` | Accept self-signed certificates |
| `RCON_ADDR` / `RCON_PASS` | yes | | Minecraft RCON address and password |
| `GOTIFY_URL` / `GOTIFY_TOKEN` | yes | | Gotify base URL and app token |
| `PUBLIC_BASE_URL` | yes | | Public URL that reaches `HTTP_ADDR`; used in the removal link |
| `HTTP_ADDR` | no | `127.0.0.1:8086` | Listen address of the removal endpoint |
| `ACTION_SECRET` | yes | | HMAC secret (`openssl rand -hex 32`) |
| `DB_PATH` | no | `/data/whitelist.db` | SQLite file |
| `POLL_INTERVAL_SECONDS` | no | `15` | Mailbox polling interval (minimum 5) |
| `MAX_PER_SENDER` | no | `2` | Successful additions per sender |
| `ALLOWED_DOMAINS` | no | empty | Comma-separated sender domains; empty allows all |
| `REQUIRE_AUTH_PASS` | no | `false` | Require `spf=pass` or `dkim=pass` in `Authentication-Results` |

## Exposing the removal link

The removal link must be reachable from your phone. Put `HTTP_ADDR` behind a reverse proxy or a tunnel (for example Cloudflare Tunnel) and set `PUBLIC_BASE_URL` to that address. Only `/remove` is served, and every request needs a valid signature.

## Security notes

- Keep RCON bound to `127.0.0.1`. Never expose it to the internet.
- The `From` header can be forged. Use `ALLOWED_DOMAINS` and `REQUIRE_AUTH_PASS=true` if your mail server adds `Authentication-Results` headers.
- Keep `.env` and `data/` out of version control (already in `.gitignore`).
- Use a dedicated mailbox, a strong RCON password and a random `ACTION_SECRET`.
- Changing `ACTION_SECRET` invalidates all old removal links.

## Database tables

- `additions`: sender, nickname, timestamps. Counts toward the per-sender limit.
- `banned_senders`: senders banned after a removal.
- `audit_log`: successful additions and removals only.

## Troubleshooting

- `rcon error ... connection refused`: RCON is not reachable. The mail is retried automatically.
- `no whitelist change ... already whitelisted`: expected, nothing is counted or notified.
- `imap login`: check `IMAP_USER`, `IMAP_PASS` and `IMAP_ADDR`.
- No Gotify message: check `GOTIFY_URL` and `GOTIFY_TOKEN`.

## License

MIT. See [LICENSE](LICENSE).
