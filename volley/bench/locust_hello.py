from locust import FastHttpUser, HttpUser, task
import os

Base = FastHttpUser if os.environ.get("LOCUST_CLIENT", "fast") == "fast" else HttpUser


class Hello(Base):
    @task
    def index(self):
        self.client.get("/")
