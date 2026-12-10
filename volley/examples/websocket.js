// Like websocket.py: one socket per VU, then timed echoes.
import { http, check } from "volley";

let ws;

export async function onStart() {
  ws = await http.websocket("/ws", { name: "/ws" });
  await ws.send(`hello from ${__VU}`);
  check((await ws.recv()) === `hello from ${__VU}`, "greeting echoed");
}

export const tasks = [
  [9, async () => check((await ws.request("ping")) === "ping", "echo")],
  [1, async () => {
    const back = new Uint8Array(await ws.request(new Uint8Array([0, 1])));
    check(back.length === 2 && back[1] === 1, "binary echo");
  }],
];
