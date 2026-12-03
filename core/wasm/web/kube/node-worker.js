// The worker side of `workerNode` (node.js): one lab cluster node. Holds
// the compiled core and one host (a core instance and its p3 runner) per
// program; many tasks run at once, each replying when it ends.
import { makeHost } from "../task.js";
import { compileP3 } from "../p3.js";

let core = null;
const hosts = {};
onmessage = async ({ data: m }) => {
  try {
    let r = true;
    if (m.op === "init") {
      core = m.core instanceof WebAssembly.Module ? m.core : await WebAssembly.compile(m.core);
    } else if (m.op === "bundle") {
      // A compiled bundle ({ plan, modules }) posted from the page, or its bytes.
      const comp = m.comp instanceof ArrayBuffer || ArrayBuffer.isView(m.comp) ? await compileP3(m.comp) : m.comp;
      hosts[m.name] = await makeHost(core, comp);
    } else if (m.op === "run") {
      hosts[m.bundle].run(m.argv, { stdin: m.stdin, disk: m.disk, env: m.env, limits: m.limits })
        .then((r) => postMessage({ id: m.id, r }), (e) => postMessage({ id: m.id, err: String(e && e.message || e) }));
      return;
    } else if (m.op === "put") {
      r = await hosts[m.bundle].put(m.disk, m.path, m.data, m.append);
    }
    postMessage({ id: m.id, r });
  } catch (e) {
    postMessage({ id: m.id, err: String(e && e.message || e) });
  }
};
