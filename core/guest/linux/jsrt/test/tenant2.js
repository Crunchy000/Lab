// A second tenant for guest/jsrt.sh's shared base: a few lines of its own
// on top of the base, with its own environment.
let served = 0;
export default {
  fetch(request, env) {
    served++;
    const url = new URL(request.url);
    if (url.pathname === "/env")
      return Response.json({ served, greeting: env.GREETING, module: "JSRT_MODULE_B64" in env, other: env.ALPHA_ONLY ?? null });
    return new Response(`hello from tenant beta, ${env.GREETING}\n`);
  },
};
