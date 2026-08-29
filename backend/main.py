"""
ShareHost backend — API + relay.

Run with: uvicorn main:app --host 0.0.0.0 --port 8000
(put TLS termination in front of this in production — nginx/caddy, per
security requirement of TLS for all backend communication)
"""

import asyncio
import base64
import json
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel

import database as db
import auth
from relay import relay_manager

app = FastAPI(title="ShareHost Backend")

# The marketing site (Cloudflare) and this backend (Railway) live on
# different origins, so the dashboard's fetch() calls need CORS allowed.
# Lock this down to your real domain(s) once you have one instead of "*".
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://web.sharehost.indevs.in"],
    allow_methods=["*"],
    allow_headers=["*"],
)

FRONTEND_DIR = Path(__file__).parent.parent / "frontend"
RELEASES_DIR = Path(__file__).parent / "releases"
RELEASES_DIR.mkdir(exist_ok=True)
app.mount("/releases", StaticFiles(directory=RELEASES_DIR), name="releases")


# ---------------- Tunnel routing (Host-header based) ----------------
# Runs as middleware — i.e. before any normal route matching — so a request
# arriving on <random>.t.sharehost.indevs.in gets proxied to the tunnel's
# host machine regardless of what path it hits, instead of colliding with
# this backend's own /api/*, /dashboard, etc. routes.
#
# Limitation: this only proxies HTTP(S) traffic (it parses/rebuilds real
# HTTP requests+responses). Tunneling a raw TCP protocol that isn't
# HTTP-shaped — a database port, for instance — isn't supported by this
# request/response bridge; that would need a raw byte-stream tunnel instead.

@app.middleware("http")
async def tunnel_routing_middleware(request: Request, call_next):
    host_header = (request.headers.get("host") or "").split(":")[0]
    tunnel = db.get_tunnel_by_hostname(host_header)
    if not tunnel:
        return await call_next(request)

    session = db.get_session(tunnel["session_id"])
    if not session or session["status"] not in ("pending", "active"):
        return Response(content='{"detail":"tunnel not active"}', status_code=410,
                         media_type="application/json")
    if session["expires_at"] <= time.time():
        db.set_session_status(tunnel["session_id"], "expired")
        return Response(content='{"detail":"tunnel expired"}', status_code=410,
                         media_type="application/json")
    if not relay_manager.has_host(tunnel["session_id"]):
        return Response(content='{"detail":"tunnel host not connected"}', status_code=502,
                         media_type="application/json")

    body = await request.body()
    query = str(request.url.query)
    req_payload = {
        "method": request.method,
        "path": request.url.path + (f"?{query}" if query else ""),
        "headers": {k: v for k, v in request.headers.items() if k.lower() != "host"},
        "body_b64": base64.b64encode(body).decode(),
    }
    request_id = str(uuid.uuid4())

    try:
        result = await relay_manager.send_http_request_to_host(
            tunnel["session_id"], request_id, req_payload
        )
    except asyncio.TimeoutError:
        return Response(content='{"detail":"tunnel host timed out"}', status_code=504,
                         media_type="application/json")
    except RuntimeError:
        return Response(content='{"detail":"tunnel host not connected"}', status_code=502,
                         media_type="application/json")

    db.touch_session_activity(tunnel["session_id"])
    response_body = base64.b64decode(result.get("body_b64", ""))
    response_headers = {
        k: v for k, v in result.get("headers", {}).items()
        if k.lower() not in ("content-length", "transfer-encoding", "connection")
    }
    return Response(content=response_body, status_code=result.get("status", 502),
                     headers=response_headers)

RATE_LIMIT_WINDOW = 60
RATE_LIMIT_MAX_REQUESTS = 30
_rate_buckets: dict[str, list[float]] = {}


def rate_limit(key: str):
    now = time.time()
    bucket = _rate_buckets.setdefault(key, [])
    bucket[:] = [t for t in bucket if now - t < RATE_LIMIT_WINDOW]
    if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
        raise HTTPException(status_code=429, detail="rate limit exceeded")
    bucket.append(now)


@app.on_event("startup")
async def startup():
    db.init_db()
    asyncio.create_task(_expiration_loop())


async def _expiration_loop():
    """Backend-enforced expiration — never trust the client to self-expire (spec section 8)."""
    while True:
        expired = db.expire_due_sessions()
        for session_id in expired:
            await relay_manager.force_disconnect(session_id, reason="session expired")
        await asyncio.sleep(15)


# ---------------- Device registration ----------------

class RegisterDeviceRequest(BaseModel):
    device_id: str
    public_key: str  # base64 ed25519 public key
    label: str | None = None


@app.post("/api/devices/register")
def register_device(req: RegisterDeviceRequest):
    rate_limit(f"register:{req.device_id}")
    if db.get_device(req.device_id):
        raise HTTPException(status_code=409, detail="device already registered")
    db.register_device(req.device_id, req.public_key, req.label)
    return {"status": "registered", "device_id": req.device_id}


@app.get("/api/devices/{device_id}/challenge")
def get_challenge(device_id: str):
    if not db.get_device(device_id):
        raise HTTPException(status_code=404, detail="unknown device")
    return {"challenge": auth.issue_challenge(device_id)}


class AuthRequest(BaseModel):
    device_id: str
    signature: str  # base64 signature over the issued challenge


def _authenticate(req: AuthRequest) -> dict:
    device = db.get_device(req.device_id)
    if not device or device["revoked"]:
        raise HTTPException(status_code=401, detail="device not authorized")
    if not auth.verify_challenge_response(req.device_id, device["public_key"], req.signature):
        raise HTTPException(status_code=401, detail="challenge verification failed")
    db.touch_device(req.device_id)
    return device


@app.get("/api/devices")
def list_devices():
    devices = db.list_devices()
    for d in devices:
        d.pop("public_key", None)  # dashboard doesn't need to display the raw key
    return devices


# ---------------- Sessions ----------------

class CreateSessionRequest(AuthRequest):
    type: str  # 'terminal' | 'tunnel'
    duration_seconds: int
    local_port: int | None = None  # required for tunnel sessions


@app.post("/api/sessions/create")
def create_session(req: CreateSessionRequest):
    device = _authenticate(req)
    if req.type not in ("terminal", "tunnel"):
        raise HTTPException(status_code=400, detail="invalid session type")
    if req.type == "tunnel" and not req.local_port:
        raise HTTPException(status_code=400, detail="local_port required for tunnel sessions")

    session_id = auth.generate_session_id()
    credential, credential_hash = auth.generate_session_credential()
    expires_at = db.create_session(
        session_id=session_id,
        host_device_id=device["device_id"],
        type_=req.type,
        credential_hash=credential_hash,
        duration_seconds=req.duration_seconds,  # server clamps to MAX_SESSION_SECONDS internally
    )

    result = {
        "session_id": session_id,
        "credential": credential,  # returned once; only the hash is stored
        "expires_at": expires_at,
        "session_url": f"https://sharehost.indevs.in/session/{session_id}",
    }

    if req.type == "tunnel":
        hostname = db.gen_tunnel_hostname()
        db.create_tunnel(session_id, hostname, req.local_port)
        result["tunnel_hostname"] = hostname

    return result


class JoinSessionRequest(AuthRequest):
    session_id: str


@app.post("/api/sessions/join")
def join_session(req: JoinSessionRequest):
    device = _authenticate(req)
    session = db.get_session(req.session_id)
    if not session:
        raise HTTPException(status_code=404, detail="session not found")
    if session["status"] not in ("pending", "active"):
        raise HTTPException(status_code=410, detail="session expired or revoked")
    if session["expires_at"] <= time.time():
        db.set_session_status(req.session_id, "expired")
        raise HTTPException(status_code=410, detail="session expired")

    receiver_credential, receiver_credential_hash = auth.generate_session_credential()
    db.attach_receiver(req.session_id, device["device_id"], receiver_credential_hash)
    return {
        "status": "joined",
        "session_id": req.session_id,
        "credential": receiver_credential,  # returned once; only the hash is stored
    }


@app.get("/api/sessions/active")
def active_sessions():
    return db.list_active_sessions()


@app.post("/api/sessions/{session_id}/revoke")
def revoke_session(session_id: str):
    session = db.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="session not found")
    db.set_session_status(session_id, "revoked")
    return {"status": "revoked"}


# ---------------- WebSocket relay ----------------
# Auth model: caller connects, then sends a single JSON auth frame
# {device_id, session_id, credential, role} before any data is relayed.
# Unauthenticated frames are never forwarded.

async def _authenticate_ws(ws: WebSocket) -> dict | None:
    try:
        frame = await asyncio.wait_for(ws.receive_json(), timeout=10)
    except Exception:
        await ws.close(code=4000, reason="auth frame required")
        return None

    session_id = frame.get("session_id")
    credential = frame.get("credential")
    role = frame.get("role")

    session = db.get_session(session_id) if session_id else None
    if not session or session["status"] not in ("pending", "active"):
        await ws.close(code=4001, reason="invalid or expired session")
        return None
    if session["expires_at"] <= time.time():
        db.set_session_status(session_id, "expired")
        await ws.close(code=4001, reason="session expired")
        return None
    if role not in ("host", "receiver"):
        await ws.close(code=4000, reason="invalid role")
        return None

    expected_hash = session["credential_hash"] if role == "host" else session["receiver_credential_hash"]
    if not expected_hash or not auth.verify_credential(credential or "", expected_hash):
        await ws.close(code=4003, reason="invalid credential")
        return None

    return {"session": session, "role": role, "device_id": frame.get("device_id", "")}


@app.websocket("/ws/relay")
async def relay_endpoint(websocket: WebSocket):
    await websocket.accept()
    ctx = await _authenticate_ws(websocket)
    if not ctx:
        return

    session_id = ctx["session"]["session_id"]
    session_type = ctx["session"]["type"]
    role = ctx["role"]
    db.log_connection(session_id, ctx["device_id"], role)
    if role == "host":
        await relay_manager.attach_host(session_id, websocket)
        db.set_session_status(session_id, "active")
    else:
        await relay_manager.attach_receiver(session_id, websocket)

    try:
        while True:
            message = await websocket.receive()
            if message["type"] != "websocket.receive":
                continue
            data = message.get("bytes") or message.get("text")
            if data is None:
                continue
            db.touch_session_activity(session_id)

            # Tunnel sessions don't stream raw bytes between two peers —
            # the host sends back JSON "http_response" frames that need to
            # be matched to a waiting HTTP caller (see the tunnel routing
            # middleware above), not forwarded anywhere.
            if session_type == "tunnel" and role == "host":
                try:
                    parsed = json.loads(data)
                except (json.JSONDecodeError, TypeError):
                    continue
                if parsed.get("type") == "http_response" and "request_id" in parsed:
                    relay_manager.resolve_pending_http(parsed["request_id"], parsed)
                continue

            if role == "host":
                await relay_manager.forward_from_host(session_id, data)
            else:
                await relay_manager.forward_from_receiver(session_id, data)
    except WebSocketDisconnect:
        pass
    finally:
        relay_manager.detach(session_id, role)
        db.log_disconnection(session_id, ctx["device_id"])


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/install.sh")
def install_script():
    return FileResponse(
        Path(__file__).parent / "install.sh",
        media_type="text/x-sh",
    )



# ---------------- Serve dashboard & session pages ----------------
# These need the backend running to actually do anything (they call /api/*
# and open /ws/relay), so they're served from here rather than the static
# marketing site on Cloudflare.

@app.get("/dashboard")
def dashboard_page():
    return FileResponse(FRONTEND_DIR / "dashboard" / "index.html")


@app.get("/session/{session_id}")
def session_page(session_id: str):
    return FileResponse(FRONTEND_DIR / "session" / "index.html")

