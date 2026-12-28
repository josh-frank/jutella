"""Blind relay: it only ever sees room IDs and ciphertext."""
import asyncio, os, re, time
from collections import deque
from websockets.asyncio.server import serve, broadcast
from websockets.exceptions import ConnectionClosed

rooms = {}  # room id -> (clients, last 100 encrypted messages)

async def handler(ws):
    room = None
    try:
        room = await asyncio.wait_for(ws.recv(), 10)
        if not isinstance(room, str) or not re.fullmatch(r"[0-9a-f]{64}", room):
            return
        if room not in rooms and len(rooms) >= 100:
            idle = next((r for r, (c, _) in rooms.items() if not c), None)
            if idle is None:
                return
            del rooms[idle]
        clients, history = rooms.setdefault(room, (set(), deque(maxlen=100)))
        if len(clients) >= 50:
            return
        for old in history:
            broadcast([ws], old)
        clients.add(ws)
        tokens, last = 10.0, time.monotonic()
        async for msg in ws:
            now = time.monotonic()
            tokens, last = min(10.0, tokens + now - last), now
            if tokens < 1 or not isinstance(msg, str):
                await ws.close(1008, "slow down")
                break
            tokens -= 1
            history.append(msg)
            broadcast(clients, msg)
    except (ConnectionClosed, asyncio.TimeoutError):
        pass
    finally:
        if room in rooms:
            rooms[room][0].discard(ws)

async def main():
    origin = os.environ.get("ORIGIN")
    async with serve(handler, "127.0.0.1", 8765, max_size=8192,
                     origins=[origin] if origin else None) as server:
        await server.serve_forever()

asyncio.run(main())
