# ShareHost

Self-hosted remote terminal sharing and port-tunneling platform.

## What's implemented in this scaffold

- **Backend** (`backend/`, FastAPI): device registration, ed25519
  challenge-response auth, session/tunnel creation with server-enforced
  10-day max duration, WebSocket relay, backend-driven expiration loop
  (checks every 15s — never trusts the client to self-expire), basic rate
  limiting. Also serves `/dashboard` and `/session/<id>` directly (see
  `frontend/` below), and CORS is enabled for the marketing site's separate
  origin. Ready to deploy on Railway (`requirements.txt`, `Procfile`,
  configurable DB path via `SHAREHOST_DB_PATH`).
- **Database** (`backend/database.py`, SQLite): `devices`, `sessions`,
  `tunnels`, `session_connections` tables per the spec. Only public keys are
  stored; private keys never touch the backend.
- **CLI client** (`client/sharehost_cli.py`): `host`, `connect`, `tunnel`,
  `status`, `stop`, `logout`, `uninstall`. Generates a per-device ed25519
  keypair on first run (`client/identity.py`), stored at `~/.sharehost/`
  with `0600`/`0700` permissions. Includes the TOFU host-identity check and
  the "AYO WTF" mismatch banner — cosmetic text over a real trust-on-first-use
  verification (`identity.check_host_identity` / `trust_host_identity`).
- **Frontend**:
  - `frontend/marketing/` — the public landing page (marketing site,
    logo, install command). Deployable standalone to Cloudflare Workers
    static assets, or served by the same nginx/Caddy as the backend.
  - `frontend/session/index.html` — xterm.js browser terminal, relays over
    WebSocket only, never executes anything itself.
  - `frontend/dashboard/index.html` — devices/sessions overview with
    revoke controls.
- **Installer**: `backend/install.sh` — served live at `/install.sh` by the
  backend itself. Detects OS/arch, downloads + checksum-verifies a release
  from the backend's own `/releases`, falls back to a pip source install
  (with AWS-instance detection to decide whether `--break-system-packages`
  is needed) if no prebuilt binary exists yet for that platform.
- **systemd**: `systemd/sharehost-tunnel.service.template` for persistence
  across SSH logout, with bounded auto-restart.

## Running the backend locally

```bash
cd backend
pip install fastapi uvicorn websockets pynacl
uvicorn main:app --reload --port 8000
```

Put this behind TLS (nginx/caddy) before exposing it — the backend itself
does not terminate TLS.

## Running the CLI locally

```bash
cd client
pip install click httpx websockets pynacl
python3 sharehost_cli.py host
```

In another terminal/machine, pointed at the same `SHAREHOST_BACKEND_HTTP`/
`SHAREHOST_BACKEND_WS`:

```bash
python3 sharehost_cli.py connect <session-id>
```

## Deploying the marketing site

The landing page (`frontend/marketing/`) is fully static — no build step —
and can be deployed on its own, independent of the backend.

### Cloudflare Workers (recommended)

A `wrangler.jsonc` is already set up at the project root, pointing at
`frontend/marketing`.

```bash
npm install -g wrangler
wrangler login
wrangler deploy
```

This gives you a live `*.workers.dev` URL immediately. For a custom domain
already on Cloudflare DNS: **Workers & Pages → your worker → Settings →
Domains & Routes → Add → Custom Domain**. Cloudflare issues the certificate
automatically.

To update the page later: edit `frontend/marketing/index.html`, run
`wrangler deploy` again.

### Netlify (drag-and-drop)

Go to https://app.netlify.com/drop and drag in the `frontend/marketing/`
folder. Live instantly at a `*.netlify.app` URL; add a custom domain under
**Site settings → Domain management**.

### Same box as the backend (nginx/Caddy)

If you're running the backend on your own VPS, serve the marketing site
from the same reverse proxy that terminates TLS for it — e.g. with Caddy:

```
sharehost.indevs.in {
    root * /var/www/sharehost/frontend/marketing
    file_server
    reverse_proxy /api/* localhost:8000
    reverse_proxy /ws/*  localhost:8000
}
```

The `session/` and `dashboard/` pages can be served the same way, on their
own paths, once wired up to a real host/proxy setup.

## Deploying the backend (Railway)

Unlike the marketing site, the backend is a real running process — it needs
somewhere that keeps a server alive, not a static-file host. Railway works
well for this and doesn't need a Dockerfile.

The `dashboard` and `session` pages are now served *by the backend itself*
(`/dashboard` and `/session/<id>`) rather than needing a separate static
host, since they only work once they can actually call the API and open the
relay websocket.

### 1. Push this project to a GitHub repo

Railway deploys from a GitHub repo (or its CLI). If you haven't already:

```bash
cd sharehost
git init
git add .
git commit -m "sharehost"
git branch -M main
git remote add origin https://github.com/<you>/sharehost.git
git push -u origin main
```

### 2. Create the Railway service

1. Go to https://railway.app → **New Project → Deploy from GitHub repo**.
2. Pick your `sharehost` repo.
3. Once created, open the service → **Settings → Root Directory**, set it
   to `backend`. This tells Railway to build/run from `backend/` instead of
   the repo root, so it finds `requirements.txt` and `main.py` directly.
4. Railway auto-detects Python from `requirements.txt`. Under
   **Settings → Deploy**, the start command should already be picked up
   from the `Procfile` (`uvicorn main:app --host 0.0.0.0 --port $PORT`) —
   if not, set it there manually.

### 3. Add a persistent volume for the database

Without this, every redeploy wipes the SQLite database (devices, sessions,
everything) because Railway's filesystem isn't persistent by default.

1. On the service, go to **Settings → Volumes → New Volume**.
2. Mount path: `/data`.
3. Go to **Variables** and add:
   ```
   SHAREHOST_DB_PATH=/data/sharehost.db
   ```
   (`database.py` reads this env var — see `get_db()`/`DB_PATH`.)

   Also set (optional, defaults to `t.sharehost.indevs.in`):
   ```
   SHAREHOST_TUNNEL_DOMAIN=t.sharehost.indevs.in
   ```
   Tunnel URLs use this as their suffix (`<random>.t.sharehost.indevs.in`).
   For this to actually resolve and route traffic, add a **wildcard DNS
   record** — `*.t` → your Railway/VPS IP (or Railway's CNAME target) — and
   make sure TLS covers that wildcard (Cloudflare's Total TLS feature, or a
   Caddy/Certbot DNS-01 wildcard cert, covers multi-level subdomains like
   this; Cloudflare's default Universal SSL only covers one level and won't
   be enough on its own).

### 4. Deploy

Railway deploys automatically on push once it's set up. Watch the
**Deployments** tab for build/start logs. Once it's live, Railway gives you
a `*.up.railway.app` URL — check `https://<that-url>/api/health` returns
`{"status":"ok"}`.

### 5. Point the marketing site's install command at the real backend

The install script and CLI default to `sharehost.indevs.in`. Once the
backend has a real URL (Railway's default, or your own custom domain
attached under **Settings → Networking → Custom Domain**), update:

- `backend/install.sh` → the `REPO_BASE` variable (or just set the
  `SHAREHOST_REPO_BASE` env var on Railway instead of editing the file)
- `client/config.py` → `DEFAULT_BACKEND_HTTP` / `DEFAULT_BACKEND_WS`
- The install command shown in `frontend/marketing/index.html`

### 6. Custom domain + CORS

If you attach a custom domain to the Railway service (**Settings →
Networking → Custom Domain**), also tighten CORS in `backend/main.py` —
it's currently wide open (`allow_origins=["*"]`) to make first deploys
easy. Change it to your actual marketing-site domain once you have one:

```python
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://sharehost.indevs.in"],
    allow_methods=["*"],
    allow_headers=["*"],
)
```

## Releases: how binaries actually get to users

Because the repo is **private**, GitHub Release asset URLs require an auth
token to download — a public `curl | bash` command would break for anyone
without repo access. So releases are hosted a different way here: **the
backend serves them itself**, from `backend/releases/`, at
`https://sharehost.indevs.in/releases/<file>`. No GitHub auth involved, and
`install.sh` (also served by the backend, at `/install.sh`) already points
at `SHAREHOST_REPO_BASE=https://sharehost.indevs.in/releases` by default.

Already included in this project, tested and working:

- `backend/releases/sharehost-linux-amd64.tar.gz` (+ `.sha256`) — a real,
  built-and-verified binary. Works for Ubuntu, Debian, and Fedora (all
  glibc-based, so one binary covers all three).
- `backend/releases/sharehost-client-src.tar.gz` — a pip-installable
  source package, used automatically by `install.sh` as a fallback for any
  OS/arch that doesn't have a prebuilt binary yet (e.g. macOS, until you
  run the workflow below; or Linux arm64).
- `backend/releases/sharehost-tunnel.service.template` — the systemd unit,
  fetched by the pip-fallback path too.

Because these live inside `backend/`, they deploy to Railway automatically
along with everything else — no separate upload step needed for what's
already here.

### Why there's no real macOS binary yet

PyInstaller can't cross-compile — it can only build for the OS/arch it's
actually *running on*. This project was built in a Linux sandbox, which can
produce a genuine, tested Linux x86_64 binary (see above), but cannot
produce a real macOS binary at all — there's no macOS toolchain available
in a Linux container. Rather than hand you something untested that would
silently fail on a Mac, the honest fix is: build it on an actual Mac. The
included GitHub Actions workflow does exactly that, automatically.

### Getting real macOS (and Linux arm64) builds via CI

`.github/workflows/release.yml` is already set up. On every push of a tag
matching `v*` (e.g. `v0.1.0`), it:

1. Builds on **actual runners** for each target — `ubuntu-latest` (Linux
   amd64), `macos-13` (Intel Mac), and `macos-14` (Apple Silicon) — using
   the same `client/build_release.sh` script.
2. Commits the resulting `.tar.gz` + `.sha256` files straight into
   `backend/releases/` on `main`.
3. That push to `main` triggers Railway's auto-deploy, so the new binaries
   go live at `/releases/...` without you touching anything else.

To cut a release:

```bash
git tag v0.1.0
git push origin v0.1.0
```

Then check the **Actions** tab on GitHub for build status. Once it's green
and Railway redeploys, `curl -s https://sharehost.indevs.in/releases/sharehost-darwin-arm64.tar.gz -o /dev/null -w "%{http_code}"`
should return `200`.

This works fine with a private repo — Actions runs on private repos too,
and the workflow uses the repo's own built-in `GITHUB_TOKEN` to push the
commit back, no extra secrets needed.

### Testing install.sh locally before relying on the live backend

```bash
cd backend
uvicorn main:app --reload --port 8000
# in another terminal:
SHAREHOST_REPO_BASE=http://127.0.0.1:8000/releases bash install.sh
```

## What's intentionally left as follow-up work

This is a working skeleton, not a finished product. Before this goes near
real traffic:

- **Receiver credential handoff**: fixed for the CLI — `join_session` now
  issues the receiver its own credential (separate from the host's), and
  `sharehost connect <id>` uses it correctly end-to-end. This was the bug
  behind the earlier `sharehost connect` failures. Still open for the
  **browser** path specifically — see below.
- **Host public-key exchange over the relay handshake** so
  `identity.check_host_identity` has a real key to compare against per
  connection, not just per session_id.
- **Browser-based receiver auth** — `sharehost connect <id>` from the CLI
  does full ed25519 challenge-response auth and works end-to-end. The
  browser session page (`frontend/session/index.html`) can't replicate that
  signing yet (needs a WebCrypto routine), so it currently fails
  authentication cleanly rather than silently — CLI is the supported path
  for now.
- **Host public-key exchange over the relay handshake** so
  `identity.check_host_identity` has a real key to compare against per
  connection, not just per session_id.
- **Raw TCP tunnels** — the tunnel routing (Host-header middleware in
  `main.py` ↔ `client/sharehost_cli.py`'s `_run_tunnel`) bridges real HTTP
  request/response traffic end-to-end. It assumes the tunneled local port
  speaks HTTP; a non-HTTP TCP protocol (a raw database port, for instance)
  isn't carried by this — that would need a separate byte-stream tunnel
  mode.
- **macOS binaries** — not yet built (need the CI workflow's first tag push
  to actually run; see the Releases section above).
- **Linux arm64 binary** — same story, covered by the CI workflow's
  `build_release.sh` run once you add an arm64 runner to the matrix (not
  included yet since GitHub-hosted Linux arm64 runners are still limited).
- Connection/resource limits per device, structured audit logging with
  secrets scrubbed, and moving the in-memory challenge/relay state to
  something shared (Redis) if you run more than one backend process.
