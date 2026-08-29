"""
ShareHost — relay / session manager.

The relay forwards authenticated bytes between a host connection and a
receiver connection for a given session_id. It never interprets or executes
anything itself — it is a dumb, authenticated pipe. This is what keeps the
backend from ever being able to "execute" on the host, and prevents the
browser from directly executing commands on the backend (spec section 3/12).

For tunnel sessions specifically, there's no "receiver" websocket — the
other side is an arbitrary HTTP client hitting a *.t.sharehost.indevs.in
hostname. Those requests come in over plain HTTP (see main.py's tunnel
routing middleware), get forwarded to the host over its existing relay
websocket as a JSON "http_request" frame, and the host's JSON
"http_response" reply is matched back to the waiting HTTP caller by
request_id via the pending-futures map below.
"""

import asyncio
import json
from dataclasses import dataclass, field

from fastapi import WebSocket


@dataclass
class RelayRoom:
    session_id: str
    host_ws: WebSocket | None = None
    receiver_ws: WebSocket | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class RelayManager:
    def __init__(self):
        self._rooms: dict[str, RelayRoom] = {}
        self._pending_http: dict[str, asyncio.Future] = {}

    def _room(self, session_id: str) -> RelayRoom:
        if session_id not in self._rooms:
            self._rooms[session_id] = RelayRoom(session_id=session_id)
        return self._rooms[session_id]

    async def attach_host(self, session_id: str, ws: WebSocket):
        room = self._room(session_id)
        room.host_ws = ws

    async def attach_receiver(self, session_id: str, ws: WebSocket):
        room = self._room(session_id)
        room.receiver_ws = ws

    def detach(self, session_id: str, role: str):
        room = self._rooms.get(session_id)
        if not room:
            return
        if role == "host":
            room.host_ws = None
        else:
            room.receiver_ws = None
        if room.host_ws is None and room.receiver_ws is None:
            self._rooms.pop(session_id, None)

    async def forward_from_receiver(self, session_id: str, data):
        room = self._rooms.get(session_id)
        if room and room.host_ws is not None:
            await room.host_ws.send_bytes(data) if isinstance(data, (bytes, bytearray)) else \
                await room.host_ws.send_text(data)

    async def forward_from_host(self, session_id: str, data):
        room = self._rooms.get(session_id)
        if room and room.receiver_ws is not None:
            await room.receiver_ws.send_bytes(data) if isinstance(data, (bytes, bytearray)) else \
                await room.receiver_ws.send_text(data)

    def has_host(self, session_id: str) -> bool:
        room = self._rooms.get(session_id)
        return bool(room and room.host_ws is not None)

    # ---------------- tunnel HTTP request/response correlation ----------------

    def resolve_pending_http(self, request_id: str, response: dict):
        fut = self._pending_http.get(request_id)
        if fut and not fut.done():
            fut.set_result(response)

    async def send_http_request_to_host(self, session_id: str, request_id: str,
                                          req: dict, timeout: float = 20.0) -> dict:
        room = self._rooms.get(session_id)
        if not room or room.host_ws is None:
            raise RuntimeError("tunnel host not connected")

        loop = asyncio.get_event_loop()
        fut = loop.create_future()
        self._pending_http[request_id] = fut
        try:
            payload = json.dumps({"type": "http_request", "request_id": request_id, **req})
            await room.host_ws.send_text(payload)
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending_http.pop(request_id, None)

    async def force_disconnect(self, session_id: str, reason: str = "session expired"):
        room = self._rooms.pop(session_id, None)
        if not room:
            return
        for ws in (room.host_ws, room.receiver_ws):
            if ws is not None:
                try:
                    await ws.close(code=4001, reason=reason)
                except Exception:
                    pass


relay_manager = RelayManager()
