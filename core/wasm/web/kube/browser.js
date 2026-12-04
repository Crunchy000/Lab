// A small web browser for the lab: an address bar and a frame. Requests go
// through the lab's network (net.js), the same path curl takes, so nothing
// leaves the page. Page JavaScript, not verified.
//
// What a page can do, and why it cannot reach the demo or the internet:
// * It is shown in an <iframe sandbox="allow-scripts allow-forms"> from
//   srcdoc, with no allow-same-origin: an opaque origin, so its scripts
//   cannot touch this page's DOM, storage or the core, and cannot open
//   windows or navigate the top page.
// * A Content-Security-Policy is put first in its <head>: no network at all
//   (default-src 'none'; only inline styles and scripts, data: images and
//   fonts; form-action 'none'). Stylesheets, images and scripts it names are
//   fetched here, through the lab, and inlined.
// * Links and form submissions are posted to this page as plain URLs; only
//   messages from the frame's own window are taken, and they only navigate
//   this browser.
// * If a script navigates the frame somewhere else anyway, the frame is put
//   back and the browser says so.

const enc = new TextEncoder();
const dec = new TextDecoder();
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; font-src data:; media-src data:; form-action 'none'; base-uri 'none'";
// Injected after the CSP: links and forms ask this page to navigate.
const NAV = `<script>(()=>{const go=(m)=>parent.postMessage({lab:m},"*");
document.addEventListener("click",(e)=>{const a=e.target.closest&&e.target.closest("a[href]");if(!a||e.defaultPrevented)return;const h=a.getAttribute("href");if(!h||h.startsWith("#")||h.startsWith("javascript:"))return;e.preventDefault();go({url:a.href});});
document.addEventListener("submit",(e)=>{if(e.defaultPrevented)return;e.preventDefault();const f=e.target,d=new URLSearchParams(new FormData(f,e.submitter)).toString(),m=(f.getAttribute("method")||"get").toLowerCase();const u=f.getAttribute("action")||location.href;go(m==="post"?{url:u,method:"POST",body:d}:{url:u.split("?")[0]+"?"+d});});})();<\/script>`;

export function makeBrowser(root, lab, { home = "http://hello-py.lab.test/" } = {}) {
  root.innerHTML = `
    <form class="br-bar" autocomplete="off">
      <button type="button" class="br-b" data-a="back" title="Back" aria-label="Back">←</button>
      <button type="button" class="br-b" data-a="fwd" title="Forward" aria-label="Forward">→</button>
      <button type="button" class="br-b" data-a="reload" title="Reload" aria-label="Reload">↻</button>
      <label class="br-url"><span class="sr">Address</span><input name="u" spellcheck="false" placeholder="http://hello-py.lab.test/"></label>
      <button type="submit" class="br-go">Go</button>
    </form>
    <iframe class="br-frame" title="lab browser" sandbox="allow-scripts allow-forms" referrerpolicy="no-referrer"></iframe>
    <div class="br-st" aria-live="polite"></div>`;
  const form = root.querySelector("form");
  const input = form.elements.u;
  const frame = root.querySelector("iframe");
  const status = root.querySelector(".br-st");
  const hist = [];
  let at = -1, seq = 0, expect = false;

  const setStatus = (t) => { status.textContent = t; };
  const show = (html) => { expect = true; frame.srcdoc = html; };
  // A load we did not start (a script set location): put the page back.
  frame.addEventListener("load", () => {
    if (expect) { expect = false; return; }
    setStatus("the page tried to leave the lab: blocked");
    show(message("Blocked", "This page tried to open an address outside the lab. The lab browser only shows pages served inside the cluster."));
  });

  async function get(url, method = "GET", body = null, accept = "text/html,application/xhtml+xml,*/*;q=0.8") {
    let u = url;
    for (let hop = 0; hop < 5; hop++) {
      let p;
      try { p = new URL(u); } catch { return { error: `not an address: ${u}` }; }
      if (p.protocol !== "http:" && p.protocol !== "https:") return { error: `only http:// addresses (not ${p.protocol})` };
      const headers = [["Host", p.host], ["User-Agent", "lab-browser/1"], ["Accept", accept]];
      if (body != null) headers.push(["Content-Type", "application/x-www-form-urlencoded"]);
      const r = await lab.net.request({ method, url: p.href, headers, body: body != null ? enc.encode(body) : new Uint8Array() }, { ns: lab.config.namespace });
      if (r.error) return { error: r.error.msg, url: p.href };
      const loc = r.res.headers.find(([k]) => k === "location")?.[1];
      if (loc && r.res.status >= 300 && r.res.status < 400) { u = new URL(loc, p.href).href; method = "GET"; body = null; continue; }
      const type = r.res.headers.find(([k]) => k === "content-type")?.[1] ?? "application/octet-stream";
      return { url: p.href, status: r.res.status, type, body: r.res.body };
    }
    return { error: "too many redirects" };
  }

  const dataUrl = (type, bytes) => {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return `data:${type.split(";")[0]};base64,${btoa(s)}`;
  };

  // Parse (inertly: DOMParser runs no scripts and loads nothing), inline what
  // the page names through the lab, make links absolute, then add the CSP.
  async function prepare(html, base) {
    const doc = new DOMParser().parseFromString(html, "text/html");
    const abs = (v) => { try { return new URL(v, base).href; } catch { return null; } };
    doc.querySelectorAll("base, meta[http-equiv]").forEach((e) => e.remove());
    const jobs = [];
    for (const l of doc.querySelectorAll('link[rel~="stylesheet"][href]')) {
      const u = abs(l.getAttribute("href"));
      jobs.push((async () => {
        const r = u && (await get(u, "GET", null, "text/css,*/*;q=0.1"));
        const s = doc.createElement("style");
        s.textContent = r && !r.error && r.status < 400 ? dec.decode(r.body) : "";
        l.replaceWith(s);
      })());
    }
    doc.querySelectorAll("link").forEach((l) => { if (!/\bstylesheet\b/.test(l.rel)) l.remove(); });
    for (const el of doc.querySelectorAll("img[src], source[src], video[src], audio[src], input[type=image][src]")) {
      const u = abs(el.getAttribute("src"));
      el.removeAttribute("srcset");
      if (!u || u.startsWith("data:")) continue;
      jobs.push((async () => {
        const r = await get(u, "GET", null, "image/*,*/*;q=0.8");
        if (r.error || r.status >= 400) el.removeAttribute("src");
        else el.setAttribute("src", dataUrl(r.type, r.body));
      })());
    }
    for (const s of doc.querySelectorAll("script[src]")) {
      const u = abs(s.getAttribute("src"));
      jobs.push((async () => {
        const r = u && (await get(u, "GET", null, "*/*"));
        s.removeAttribute("src");
        s.textContent = r && !r.error && r.status < 400 ? dec.decode(r.body).replace(/<\/script/gi, "<\\/script") : "";
      })());
    }
    await Promise.all(jobs);
    for (const a of doc.querySelectorAll("a[href]")) { const h = a.getAttribute("href"); if (!h.startsWith("#")) { const u = abs(h); if (u) a.setAttribute("href", u); } }
    for (const f of doc.querySelectorAll("form")) f.setAttribute("action", abs(f.getAttribute("action") || base) ?? base);
    const head = doc.head ?? doc.documentElement.insertBefore(doc.createElement("head"), doc.body);
    head.insertAdjacentHTML("afterbegin", `<meta http-equiv="Content-Security-Policy" content="${CSP}">${NAV}`);
    return "<!doctype html>" + doc.documentElement.outerHTML;
  }

  function message(title, text) {
    return `<!doctype html><meta http-equiv="Content-Security-Policy" content="${CSP}"><body style="font:15px/1.5 system-ui,sans-serif;margin:2rem;color:#333"><h2 style="margin:0 0 .5rem">${esc(title)}</h2><p>${esc(text)}</p>`;
  }

  async function open(url, { method = "GET", body = null, push = true } = {}) {
    url = url.trim();
    if (!url) return;
    if (!/^[a-z]+:\/\//i.test(url)) url = "http://" + url;
    const n = ++seq;
    input.value = url;
    setStatus(`loading ${url}…`);
    const t0 = performance.now();
    const r = await get(url, method, body);
    if (n !== seq) return;
    if (push && !r.error) { hist.splice(at + 1); hist.push(r.url); at = hist.length - 1; }
    if (r.error) { show(message("This page can't be reached", r.error)); setStatus(r.error); return; }
    input.value = r.url;
    const ms = (performance.now() - t0).toFixed(0);
    const t = r.type.toLowerCase();
    let html;
    if (t.includes("html")) html = await prepare(dec.decode(r.body), r.url);
    else if (t.startsWith("image/")) html = `<!doctype html><meta http-equiv="Content-Security-Policy" content="${CSP}"><body style="margin:0;display:grid;place-items:center;min-height:100vh;background:#222"><img src="${dataUrl(t, r.body)}">`;
    else if (t.startsWith("text/") || t.includes("json") || t.includes("javascript") || t.includes("xml")) {
      let s = dec.decode(r.body);
      if (t.includes("json")) { try { s = JSON.stringify(JSON.parse(s), null, 2); } catch {} }
      html = `<!doctype html><meta http-equiv="Content-Security-Policy" content="${CSP}"><pre style="font:13px/1.45 ui-monospace,monospace;margin:1rem;white-space:pre-wrap">${esc(s)}</pre>`;
    } else html = message(`${r.body.length} bytes of ${r.type}`, "The lab browser shows HTML, text, JSON and images.");
    if (n !== seq) return;
    show(html);
    setStatus(`${r.status} · ${r.type.split(";")[0]} · ${r.body.length} bytes · ${ms} ms`);
  }

  form.addEventListener("submit", (e) => { e.preventDefault(); open(input.value); });
  root.querySelector(".br-bar").addEventListener("click", (e) => {
    const a = e.target.closest("[data-a]")?.dataset.a;
    if (a === "back" && at > 0) open(hist[--at], { push: false });
    else if (a === "fwd" && at < hist.length - 1) open(hist[++at], { push: false });
    else if (a === "reload" && at >= 0) open(hist[at], { push: false });
  });
  window.addEventListener("message", (e) => {
    if (e.source !== frame.contentWindow) return;
    const m = e.data?.lab;
    if (!m || typeof m.url !== "string" || m.url.length > 4096) return;
    const method = m.method === "POST" ? "POST" : "GET";
    open(m.url, { method, body: method === "POST" && typeof m.body === "string" ? m.body.slice(0, 65536) : null });
  });
  show(message("Lab browser", `Pages served inside the cluster: try ${home} once the apps are deployed, or a service name such as http://hello-rb.demo/.`));
  input.value = home;
  return { open, get url() { return hist[at] ?? null; } };
}
