// Like users.py, in JavaScript. Each VU has its own context, so `token`
// below is per VU, as in k6. Every await is the engine's.
import { http, check } from "volley";

export async function onStart() {
  const r = await http.post("/login", { json: { user: `u${__VU}` } });
  http.headers["Authorization"] = "Bearer " + r.json().token;
}

export const tasks = [
  [8, async () => {
    await http.get("/");
  }],
  [2, async () => {
    const r = await http.get("/json");
    check(r.json().message === "Hello, World!", "json message");
  }],
];
