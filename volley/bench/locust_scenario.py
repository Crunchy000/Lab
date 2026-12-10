# The same flow as examples/declared.py and users.py.
from locust import FastHttpUser, task


class Shopper(FastHttpUser):
    def on_start(self):
        r = self.client.post("/login", json={"user": "u"})
        self.auth = {"Authorization": "Bearer " + r.json()["token"]}

    @task(8)
    def index(self):
        self.client.get("/", headers=self.auth)

    @task(2)
    def api(self):
        self.client.get("/json", headers=self.auth)
        self.client.post("/json", json={"n": 1}, headers=self.auth)
