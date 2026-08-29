#!/usr/bin/env python3
"""
ShareHost CLI client.

Commands:
    sharehost host                 start hosting a terminal session
    sharehost connect <session>    connect to a session as a receiver
    sharehost tunnel <port>        expose a local port through the relay
    sharehost status               show local running session state
    sharehost stop                 stop the current session
    sharehost logout               remove local device identity
    sharehost uninstall            remove ShareHost from this machine
"""

import asyncio
import base64
import fcntl
import json
import os
import pty
import shutil
import signal
import struct
import sys
import termios
import time

import click
import httpx
import websockets

import config
import identity

TUNNEL_DURATIONS = {
    "1h": 3600, "6h": 6 * 3600, "1d": 86400,
    "3d": 3 * 86400, "7d": 7 * 86400, "10d": 10 * 86400,
}


def _authed_client() -> httpx.Client:
    return httpx.Client(base_url=config.backend_http(), timeout=15)


def _do_challenge_auth(http: httpx.Client, device_id: str, signing_key) -> str:
    resp = http.get(f"/api/devices/{device_id}/challenge")
    resp.raise_for_status()
    challenge = resp.json()["challenge"]
    return identity.sign(signing_key, challenge)


def _register_if_needed(http: httpx.Client, device_id: str, signing_key, label: str | None = None):
    resp = http.post("/api/devices/register", json={
        "device_id": device_id,
        "public_key": identity.public_key_b64(signing_key),
        "label": label,
    })
    if resp.status_code not in (200, 409):
        resp.raise_for_status()


# ---------------------------------------------------------------- host ----

@click.group()
def cli():
    pass


@cli.command()
@click.option("--duration", type=click.Choice(list(TUNNEL_DURATIONS)), default="1d",
              help="Session duration (server enforces a 10 day maximum regardless).")
def host(duration):
    """Host a terminal session and print a session ID / URL to share."""
    device_id, signing_key = identity.ensure_identity()

    with _authed_client() as http:
        _register_if_needed(http, device_id, signing_key, label=os.uname().nodename)
        signature = _do_challenge_auth(http, device_id, signing_key)

        resp = http.post("/api/sessions/create", json={
            "device_id": device_id,
            "signature": signature,
            "type": "terminal",
            "duration_seconds": TUNNEL_DURATIONS[duration],
        })
        resp.raise_for_status()
        data = resp.json()

    click.echo("Session created\n")
    click.echo(f"Session ID:\n{data['session_id']}\n")
    click.echo(f"Browser:\n{data['session_url']}\n")
    click.echo(f"CLI:\nsharehost connect {data['session_id']}\n")

    config.save_state({
        "role": "host", "session_id": data["session_id"],
        "expires_at": data["expires_at"], "pid": os.getpid(),
    })

    asyncio.run(_run_host_pty(data["session_id"], data["credential"], device_id))


async def _run_host_pty(session_id: str, credential: str, device_id: str):
    shell = os.environ.get("SHELL", "/bin/bash")
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(shell, [shell])
        return

    def _resize(rows=24, cols=80):
        try:
            fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        except OSError:
            pass

    _resize()

    async with websockets.connect(config.backend_ws()) as ws:
        await ws.send(json.dumps({
            "device_id": device_id, "session_id": session_id,
            "credential": credential, "role": "host",
        }))

        loop = asyncio.get_event_loop()

        async def pty_to_ws():
            while True:
                data = await loop.run_in_executor(None, os.read, fd, 4096)
                if not data:
                    break
                await ws.send(data)

        async def ws_to_pty():
            async for message in ws:
                data = message.encode() if isinstance(message, str) else message
                os.write(fd, data)

        try:
            await asyncio.gather(pty_to_ws(), ws_to_pty())
        finally:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            config.clear_state()


# ------------------------------------------------------------- connect ----

@cli.command()
@click.argument("session_id")
def connect(session_id):
    """Connect to a hosted terminal session as a receiver."""
    device_id, signing_key = identity.ensure_identity()

    with _authed_client() as http:
        _register_if_needed(http, device_id, signing_key)
        signature = _do_challenge_auth(http, device_id, signing_key)
        resp = http.post("/api/sessions/join", json={
            "device_id": device_id, "signature": signature, "session_id": session_id,
        })
        resp.raise_for_status()
        credential = resp.json()["credential"]

    click.echo("Connecting...\n")
    click.echo("\u2713 Session found")
    click.echo("\u2713 Device authenticated")

    # NOTE: host public-key/identity verification (TOFU) happens against the
    # host's identity key, exchanged out-of-band or via a signed relay
    # handshake in a full implementation. See identity.check_host_identity()
    # and print_host_identity_warning() below for the enforcement + UX.

    asyncio.run(_run_receiver(session_id, credential, device_id))


def print_host_identity_warning(session_id: str, old_key: str, new_key: str):
    click.echo(r"""
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@            AYO WTF IS GOING ON BRO                    @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@

REMOTE HOST IDENTIFICATION HAS CHANGED.

BRO I SWEAR I REMEMBER THIS HOST WITH A DIFFERENT KEY.

Previous host key:
SHA256:%s

Received host key:
SHA256:%s

This COULD be completely normal if the hoster reinstalled the OS,
rebuilt the VPS, or intentionally replaced the machine.

If that's expected, re-run with --trust-new-key after verifying the
fingerprint out-of-band with the host owner.

If you did NOT expect this change: DO NOT proceed. This could be a
man-in-the-middle attack. Verify with the host owner before continuing.

ShareHost has refused the connection until the identity mismatch is resolved.
""" % (old_key, new_key))


async def _run_receiver(session_id: str, credential: str, device_id: str):
    old_settings = None
    try:
        old_settings = termios.tcgetattr(sys.stdin.fileno())
        import tty
        tty.setraw(sys.stdin.fileno())
    except Exception:
        pass

    try:
        async with websockets.connect(config.backend_ws()) as ws:
            await ws.send(json.dumps({
                "device_id": device_id, "session_id": session_id,
                "credential": credential, "role": "receiver",
            }))

            loop = asyncio.get_event_loop()

            async def stdin_to_ws():
                while True:
                    data = await loop.run_in_executor(None, os.read, sys.stdin.fileno(), 1024)
                    if not data:
                        break
                    await ws.send(data)

            async def ws_to_stdout():
                async for message in ws:
                    data = message.encode() if isinstance(message, str) else message
                    os.write(sys.stdout.fileno(), data)

            await asyncio.gather(stdin_to_ws(), ws_to_stdout())
    finally:
        if old_settings:
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, old_settings)


# -------------------------------------------------------------- tunnel ----

@cli.command()
@click.argument("port", type=int)
@click.option("--duration", type=click.Choice(list(TUNNEL_DURATIONS)), default="1d")
def tunnel(port, duration):
    """Expose a local TCP port through the ShareHost relay."""
    device_id, signing_key = identity.ensure_identity()

    with _authed_client() as http:
        _register_if_needed(http, device_id, signing_key)
        signature = _do_challenge_auth(http, device_id, signing_key)
        resp = http.post("/api/sessions/create", json={
            "device_id": device_id, "signature": signature, "type": "tunnel",
            "duration_seconds": TUNNEL_DURATIONS[duration], "local_port": port,
        })
        resp.raise_for_status()
        data = resp.json()

    click.echo(f"Tunnel created: https://{data['tunnel_hostname']}")
    click.echo(f"Forwarding -> 127.0.0.1:{port}\n")

    config.save_state({
        "role": "tunnel", "session_id": data["session_id"], "local_port": port,
        "expires_at": data["expires_at"], "pid": os.getpid(),
    })

    asyncio.run(_run_tunnel(data["session_id"], data["credential"], device_id, port))


async def _run_tunnel(session_id: str, credential: str, device_id: str, port: int):
    """
    Speaks the backend's tunnel protocol: the backend sends a JSON
    "http_request" frame for each inbound HTTP request hitting the tunnel's
    public hostname, this makes a real local HTTP request to 127.0.0.1:port,
    and sends back a JSON "http_response" frame tagged with the same
    request_id so the backend can match it to the waiting caller.

    Limitation: this bridges HTTP(S) traffic specifically. A raw TCP
    protocol on the tunneled port (a database, for instance) isn't carried
    by this — that would need a different, byte-stream tunnel mode.
    """
    async with websockets.connect(config.backend_ws()) as ws:
        await ws.send(json.dumps({
            "device_id": device_id, "session_id": session_id,
            "credential": credential, "role": "host",
        }))

        async for raw in ws:
            try:
                msg = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                continue
            if msg.get("type") != "http_request":
                continue
            asyncio.create_task(_handle_tunnel_request(ws, msg, port))


async def _handle_tunnel_request(ws, msg: dict, port: int):
    request_id = msg.get("request_id")
    method = msg.get("method", "GET")
    path = msg.get("path", "/")
    headers = {k: v for k, v in msg.get("headers", {}).items()
               if k.lower() not in ("host", "content-length")}
    body = base64.b64decode(msg["body_b64"]) if msg.get("body_b64") else b""

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.request(
                method, f"http://127.0.0.1:{port}{path}", headers=headers, content=body,
            )
        response_payload = {
            "type": "http_response", "request_id": request_id,
            "status": resp.status_code, "headers": dict(resp.headers),
            "body_b64": base64.b64encode(resp.content).decode(),
        }
    except Exception as e:
        response_payload = {
            "type": "http_response", "request_id": request_id,
            "status": 502, "headers": {},
            "body_b64": base64.b64encode(f"tunnel error: {e}".encode()).decode(),
        }

    await ws.send(json.dumps(response_payload))


# ------------------------------------------------------- status/stop -----

@cli.command()
def status():
    """Show the currently running ShareHost session, if any."""
    state = config.load_state()
    if not state:
        click.echo("No active ShareHost session.")
        return
    remaining = int(state["expires_at"] - time.time())
    click.echo(f"Role:       {state['role']}")
    click.echo(f"Session ID: {state['session_id']}")
    click.echo(f"Expires in: {max(remaining, 0)}s")


@cli.command()
def stop():
    """Stop the current session."""
    state = config.load_state()
    if not state:
        click.echo("No active session to stop.")
        return
    with _authed_client() as http:
        http.post(f"/api/sessions/{state['session_id']}/revoke")
    try:
        os.kill(state["pid"], signal.SIGTERM)
    except ProcessLookupError:
        pass
    config.clear_state()
    click.echo("Session stopped.")


@cli.command()
def logout():
    """Remove local device identity (private key + device id)."""
    if click.confirm("This removes your device identity and cannot be undone. Continue?"):
        for p in (identity.IDENTITY_KEY_PATH, identity.DEVICE_ID_PATH, identity.KNOWN_HOSTS_PATH):
            if p.exists():
                p.unlink()
        click.echo("Logged out. Device identity removed.")


@cli.command()
def uninstall():
    """Remove ShareHost from this machine (config, systemd unit, binary)."""
    if not click.confirm("This will remove ShareHost entirely. Continue?"):
        return
    os.system("systemctl --user stop sharehost-tunnel.service 2>/dev/null")
    os.system("systemctl --user disable sharehost-tunnel.service 2>/dev/null")
    unit_path = os.path.expanduser("~/.config/systemd/user/sharehost-tunnel.service")
    if os.path.exists(unit_path):
        os.remove(unit_path)
    if identity.CONFIG_DIR.exists():
        shutil.rmtree(identity.CONFIG_DIR)
    click.echo("ShareHost uninstalled.")


if __name__ == "__main__":
    cli()
