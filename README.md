# DecoyPress

A WordPress honeypot. It looks like an outdated WordPress 6.8.1 site, but contains no
WordPress, no PHP and no real accounts. It records what attackers do: every request,
every password they try, and the malware they upload. Nothing they send is ever executed.

```
internet ─> your web server (TLS) ─> Unix socket ─> honeypot (container without network)
                                                       │
                                        data/: database, events.jsonl, payloads
                                          │            │              │
                                      dashboard     fail2ban      AbuseIPDB (optional)
```

## What it does

- **Records everything,** including unknown URLs and request bodies.
- **Login page and XML-RPC:** captures credentials. `system.multicall` is split into the
  individual passwords. After 4 to 15 attempts (fixed per address) a login "succeeds".
- **Fake admin area:** plugin, theme and media uploads, the file editor and new users all
  seem to work. Later visits to an "installed" webshell are recorded too.
- **Posts by intruders:** bots that got in often publish spam through XML-RPC, the REST API or
  the admin area. The title, text and links are kept and shown in the dashboard, but never
  published on your site.
- **REST API, user enumeration, plugin readmes, comments and feeds** answer like the real thing.
- **Recognises exploits** with the rules in [`decoypress/rules.yaml`](decoypress/rules.yaml).
  Requests that match no rule are still recorded.

## Installation

You need a Linux server with Docker Compose, a web server, and a (sub)domain for the honeypot.

**Use a separate domain if you can.** Browsers and blocklists may flag a fake login page,
and that can affect the reputation of the domain it is on. Never use a name that suggests
another organisation.

1. Put this directory in `/opt/decoypress` and create the configuration:

   ```sh
   cd /opt/decoypress
   cp config.example.toml config.toml
   ```

   Edit `config.toml`: set `site.url`, change the title and posts so that your honeypot
   can't be recognised by the example texts, and add your own IP addresses to
   `allowlist.networks`.

2. Create the data directories for the container's user, and start:

   ```sh
   sudo install -d -o 10001 -g 10001 -m 750 data
   sudo install -d -o 10001 -g 10001 -m 755 run
   docker compose up -d --build
   ```

3. Add the example from [`deploy/`](deploy/) for nginx, Apache or Caddy to your web server,
   adjust the name and certificates, and reload it.

   The web server must set `X-Real-IP` itself, as the examples do. If it sits behind a CDN
   or another proxy, first configure it to recover the real visitor address
   (`real_ip_header` in nginx, `mod_remoteip` in Apache). Otherwise you would record,
   block and report the CDN.

If your web server also runs in a container, mount `/opt/decoypress/run` into it.

### Check the installation

```sh
curl -I https://blog.example.org/wp-login.php             # 200, X-Powered-By: PHP/...
docker compose exec honeypot python -c \
  "import socket; socket.create_connection(('1.1.1.1', 443), 3)"   # must fail: no network
docker compose logs honeypot                              # no errors
sudo tail -1 data/events.jsonl                            # your own address, not the proxy's
```

## Viewing the results

The dashboard listens only on the server itself and has no login of its own. Open it through
an SSH tunnel, then visit <http://localhost:8081>:

```sh
ssh -L 8081:127.0.0.1:8081 your-server
```

Addresses on your allowlist are marked "Allowlisted". After changing `config.toml`, restart
the containers with `docker compose restart`.

The main results are also available on the command line:

```sh
docker compose exec honeypot decoypress report --days 7      # Markdown summary
docker compose exec honeypot decoypress blocklist            # one address per line
```

## Blocking attackers

For fail2ban, copy the two files and check the filter:

```sh
sudo cp deploy/fail2ban-filter.conf /etc/fail2ban/filter.d/decoypress.conf
sudo cp deploy/fail2ban-jail.conf   /etc/fail2ban/jail.d/decoypress.conf
sudo fail2ban-regex data/events.jsonl decoypress
sudo systemctl reload fail2ban
```

Add your own addresses to `ignoreip` first. Only requests classified as an attack count, so
opening the homepage never leads to a ban. The default of 50 attacks a day is deliberately
high: whoever you ban no longer shows you anything.

For CrowdSec or a firewall, use the output of `decoypress blocklist`.

## Reporting to AbuseIPDB

Off by default. Reports contain the attacker's address, the type of attack, counts and CVE
numbers; never captured text, passwords or your host name. Each address is reported at most
once a day, and private and allowlisted addresses never are.

1. Copy `.env.example` to `.env`, `chmod 600 .env`, and add your API key.
2. Start with `docker compose --profile abuseipdb up -d` and see in
   `docker compose logs abuseipdb` what would be reported.
3. Satisfied? Set `dry_run = false` in `config.toml` and restart the container.

## Adding detection rules

Add an entry to `decoypress/rules.yaml` and rebuild. This tags all requests to a plugin's
AJAX action:

```yaml
- id: some-plugin
  cve: CVE-2026-12345
  path: /admin-ajax\.php$
  param: {action: ^vulnerable_action$}
```

The file explains the other conditions, and how to let a fake plugin accept an upload.

## Safety and privacy

- The honeypot container has no network, a read-only file system, no privileges and an
  unprivileged user.
- Payloads are stored compressed, are never executed, and are never served to visitors. An
  "uploaded" file only returns an empty page, or a short plain text if it was a simple
  upload test. Attackers can't host pages or files on your domain.
- Pingback addresses are recorded but never fetched.
- **Payloads are real malware.** Don't extract them on a normal computer. Virus scanners may
  respond to the `data` directory.
- The database holds IP addresses and attempted passwords, some of them genuine leaked ones.
  This is personal data under the GDPR. Everything is deleted after 90 days
  (`limits.retention_days`); don't share the raw data.

## Limitations

- This is a low-interaction honeypot. It is meant to fool bots; a person who looks closely
  will notice.
- It doesn't check WordPress nonces, so that sloppy attack scripts also get through.
- Some web servers reject severely malformed requests themselves. Those appear only in the
  web server's own log.

## Development

```sh
uv sync
uv run python tools/fetch_assets.py          # static files from the official WordPress release
uv run pytest
uv run decoypress serve                         # http://localhost:8080
uv run decoypress dashboard                     # http://localhost:8081
```

## Credits and licence

ISC licence. The idea comes from [Wordpot](https://github.com/gbrindisi/wordpot) by Gianluca
Brindisi (2012); this version was written from scratch. The static WordPress files are not
part of this repository: they are downloaded during the build and fall under the GPL.
