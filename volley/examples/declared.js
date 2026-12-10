// Like declared.py: the engine loops the scenario natively and calls
// JavaScript only for the extract hook, once per VU at login.
import { scenario as declare, get, post } from "volley";

export const scenario = declare({
  onStart: [post("/login", { json: { user: "u${vu}" }, extract: (r) => ({ token: r.json().token }) })],
  headers: { Authorization: "Bearer ${token}" },
  tasks: [
    [8, get("/")],
    [2, [get("/json"), post("/json", { json: { n: 1 } })]],
  ],
});
