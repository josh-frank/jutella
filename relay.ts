// Blind relay: forwards to everyone else in the room, in arrival order. Stores nothing.
const rooms = new Map<string, Set<WebSocket>>();

Deno.serve({ hostname: "127.0.0.1", port: 8765 }, (req) => {
  if (req.headers.get("upgrade") !== "websocket") return new Response("jutella relay", { status: 426 });
  const { socket, response } = Deno.upgradeWebSocket(req);
  let room = "";
  let tokens = 20, last = Date.now();

  socket.onmessage = ({ data }) => {
    const now = Date.now();
    tokens = Math.min(20, tokens + (now - last) / 1000);
    last = now;
    if (typeof data !== "string" || data.length > 1_048_576 || tokens-- < 1) return socket.close(1008);
    try {
      const msg = JSON.parse(data);
      if (!room) {
        if (typeof msg.room !== "string" || !msg.room) return socket.close(1008);
        room = msg.room;
        rooms.set(room, (rooms.get(room) ?? new Set()).add(socket));
      }
    } catch {
      return socket.close(1008);
    }
    for (const peer of rooms.get(room)!) {
      if (peer !== socket && peer.readyState === WebSocket.OPEN) peer.send(data);
    }
  };
  socket.onclose = () => {
    rooms.get(room)?.delete(socket);
    if (!rooms.get(room)?.size) rooms.delete(room);
  };
  return response;
});
