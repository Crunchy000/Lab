// volley: JavaScript scripting for the volley load generator.
//
// JavaScript never touches HTTP here. `http.get()` returns a promise that
// the Rust engine settles once it has sent the request on the VU's own
// connection and read the response. Each VU has its own JavaScript context,
// so module-level variables are per VU, as in k6.
//
// Users: export a default async function (one iteration), or weighted
// `tasks`; optionally `onStart` and `options.thinkTime`.
//
//     import { http, check } from "volley";
//     export async function onStart() {
//       const r = await http.post("/login", { json: { user: `u${__VU}` } });
//       http.headers["Authorization"] = "Bearer " + r.json().token;
//     }
//     export default async function () {
//       const r = await http.get("/items");
//       check(r.status === 200, "items ok");
//     }
//
// Declared: export a `scenario`; the engine loops it natively and calls
// JavaScript only for `extract` hooks.
//
//     import { scenario as declare, get, post } from "volley";
//     export const scenario = declare({
//       onStart: [post("/login", { json: { user: "u${vu}" }, extract: r => ({ token: r.json().token }) })],
//       headers: { Authorization: "Bearer ${token}" },
//       tasks: [[8, get("/")], [2, [get("/json"), post("/json", { json: { n: 1 } })]]],
//     });

const request = globalThis.__volley_request;
const wsop = globalThis.__volley_ws;

function headerPairs(h) {
  if (!h) return undefined;
  const out = [];
  for (const k of Object.keys(h)) out.push([k, String(h[k])]);
  return out.length ? out : undefined;
}

function hasHeader(h, name) {
  name = name.toLowerCase();
  return Object.keys(h).some((k) => k.toLowerCase() === name);
}

/** `await sleep(seconds)`: the engine sleeps. */
export const sleep = globalThis.__volley_sleep;

export class WebSocket {
  constructor(id) {
    this.id = id;
  }
  /** A string is a text message; an ArrayBuffer or Uint8Array a binary one. */
  send(m) {
    return wsop("send", this.id, m);
  }
  /** The next message (string or ArrayBuffer), or null once closed. */
  recv() {
    return wsop("recv", this.id);
  }
  /** Send, then wait for the next message: timed like a request. */
  request(m) {
    return wsop("request", this.id, m);
  }
  close() {
    return wsop("close", this.id);
  }
}

export class Client {
  constructor() {
    /** Headers added to every request of this VU. */
    this.headers = {};
  }

  request(method, path, opts) {
    if (opts === undefined) {
      return request(method, path, headerPairs(this.headers));
    }
    const headers = Object.assign({}, this.headers, opts.headers || {});
    let body = opts.body;
    if (opts.json !== undefined) {
      body = JSON.stringify(opts.json);
      if (!hasHeader(headers, "content-type")) headers["Content-Type"] = "application/json";
    }
    let expect = opts.expect;
    if (typeof expect === "number") expect = [expect];
    return request(method, path, headerPairs(headers), body === undefined ? undefined : String(body), opts.name, expect);
  }

  get(path, opts) {
    return this.request("GET", path, opts);
  }
  post(path, opts) {
    return this.request("POST", path, opts);
  }
  put(path, opts) {
    return this.request("PUT", path, opts);
  }
  patch(path, opts) {
    return this.request("PATCH", path, opts);
  }
  del(path, opts) {
    return this.request("DELETE", path, opts);
  }
  head(path, opts) {
    return this.request("HEAD", path, opts);
  }

  /** `const ws = await http.websocket("/ws")`: ws:// or wss:// as the base URL is http or https. */
  async websocket(path, opts) {
    opts = opts || {};
    const headers = Object.assign({}, this.headers, opts.headers || {});
    const id = await wsop("connect", 0, path, headerPairs(headers), opts.name);
    return new WebSocket(id);
  }
}

/** This VU's client. */
export const http = new Client();

/** Throw (and so fail the iteration, counted by name) unless `cond`. */
export function check(cond, what) {
  if (!cond) throw new Error("check failed: " + (what || "unnamed"));
}

// ------------------------------------------------------------------ declared scenarios

export function step(method, path, opts) {
  opts = opts || {};
  const headers = Object.assign({}, opts.headers || {});
  let body = opts.body === undefined ? null : String(opts.body);
  if (opts.json !== undefined) {
    body = JSON.stringify(opts.json);
    if (!hasHeader(headers, "content-type")) headers["Content-Type"] = "application/json";
  }
  let expect = opts.expect === undefined ? null : opts.expect;
  if (typeof expect === "number") expect = [expect];
  return {
    __volley_step: true,
    method: method.toUpperCase(),
    path,
    headers,
    body,
    name: opts.name || `${method.toUpperCase()} ${path}`,
    expect,
    extract: opts.extract || null,
    think: opts.think || 0,
  };
}

export const get = (path, opts) => step("GET", path, opts);
export const post = (path, opts) => step("POST", path, opts);
export const put = (path, opts) => step("PUT", path, opts);
export const patch = (path, opts) => step("PATCH", path, opts);
export const del = (path, opts) => step("DELETE", path, opts);
export const head = (path, opts) => step("HEAD", path, opts);

/**
 * What every VU does: `onStart` once, then tasks picked by weight.
 * tasks: items are a step, an array of steps (run in order), or
 * [weight, step or array of steps]. headers: added to every step.
 * think: seconds after each task, a number or [lo, hi].
 */
export function scenario(def) {
  const common = def.headers || {};
  const one = (s) => {
    if (!s || !s.__volley_step) throw new TypeError("expected a volley step, such as get('/')");
    const h = Object.assign({}, common, s.headers);
    return Object.assign({}, s, { headers: headerPairs(h) || [] });
  };
  const many = (x) => (Array.isArray(x) ? x.map(one) : [one(x)]);
  const tasks = (def.tasks || []).map((t) =>
    Array.isArray(t) && t.length === 2 && typeof t[0] === "number" ? [t[0], many(t[1])] : [1, many(t)]
  );
  if (!tasks.length) throw new TypeError("a scenario needs at least one task");
  let think = def.think === undefined ? null : def.think;
  if (typeof think === "number") think = [think, think];
  return { __volley_scenario: true, onStart: many(def.onStart || []), tasks, think };
}
