"""Locust-style users: tasks are coroutines, and each await hands the
request to the engine."""
import volley


class Shopper(volley.User):
    async def on_start(self):
        r = await self.client.post("/login", json={"user": f"u{self.vu}"})
        self.client.headers["Authorization"] = "Bearer " + r.json()["token"]

    @volley.task(8)
    async def index(self):
        await self.client.get("/")

    @volley.task(2)
    async def api(self):
        r = await self.client.get("/json")
        assert r.json()["message"] == "Hello, World!"
