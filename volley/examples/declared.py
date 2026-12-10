"""A declared scenario: the engine loops it natively; Python runs only the
extract hook, once per VU at login."""
import volley

scenario = volley.Scenario(
    on_start=[
        volley.post("/login", json={"user": "u${vu}"},
                    extract=lambda r: {"token": r.json()["token"]}),
    ],
    headers={"Authorization": "Bearer ${token}"},
    tasks=[
        (8, volley.get("/")),
        (2, [volley.get("/json"), volley.post("/json", json={"n": 1})]),
    ],
)
