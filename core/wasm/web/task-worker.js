// The worker side of `workerTasks` (task.js): one core here hosts the
// tasks, many at once. The page terminates this worker if a task runs past
// its time limit.
import { makeHost } from "./task.js";
import { compileP3 } from "./p3.js";

let host = null;
onmessage = async ({ data: m }) => {
  try {
    let r;
    if (m.op === "init") {
      host = await makeHost(await WebAssembly.compile(m.core), await compileP3(m.bundle));
      r = true;
    } else if (m.op === "run") {
      // Not awaited: several tasks run at once, each reply when it ends.
      host.run(m.argv, { stdin: m.stdin, disk: m.disk, limits: m.limits, env: m.env ?? null, cwd: m.cwd ?? null })
        .then((r) => postMessage({ id: m.id, r }), (e) => postMessage({ id: m.id, err: String(e && e.message || e) }));
      return;
    } else if (m.op === "put") {
      r = await host.put(m.disk, m.path, m.data, m.append);
    }
    postMessage({ id: m.id, r });
  } catch (e) {
    postMessage({ id: m.id, err: String(e && e.message || e) });
  }
};
