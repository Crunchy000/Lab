// A second tenant for guest/jsrt.sh's shared base: a few lines of its own
// on top of the base, with its own environment, read from its own
// directory with what it imports.
import { greet } from "./lib/greet.js";
let served = 0;
export default {
  async fetch(request, env) {
    served++;
    const url = new URL(request.url);
    if (url.pathname === "/env")
      return Response.json({ served, greeting: env.GREETING, other: env.ALPHA_ONLY ?? null });
    if (url.pathname === "/dyn")
      return new Response((await import("./lib/greet.js")).greet("again"));
    if (url.pathname === "/outside") {
      try {
        await import("../../app/jsrt.env");
        return new Response("read outside its directory\n", { status: 500 });
      } catch (e) {
        return new Response(`refused: ${e.message}\n`);
      }
    }
    return new Response(greet(env.GREETING));
  },
};
