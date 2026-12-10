"""The smallest user: one GET per task, the per-request cost of Python."""
import volley


class Hello(volley.User):
    @volley.task
    async def index(self):
        await self.client.get("/")
