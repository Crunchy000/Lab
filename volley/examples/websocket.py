"""WebSocket chat: each VU opens a socket once, then sends messages and
times each echo. The engine owns the socket; Python only says what to send."""
import volley


class Chatter(volley.User):
    async def on_start(self):
        self.ws = await self.client.websocket("/ws", name="/ws")
        await self.ws.send(f"hello from {self.vu}")
        assert await self.ws.recv() == f"hello from {self.vu}"

    @volley.task(9)
    async def chat(self):
        reply = await self.ws.request("ping")
        assert reply == "ping", reply

    @volley.task(1)
    async def binary(self):
        assert await self.ws.request(b"\x00\x01") == b"\x00\x01"
