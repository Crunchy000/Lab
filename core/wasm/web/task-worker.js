// The worker side of `workerTasks` (task.js): runs one task at a time, each
// on a fresh core. The page terminates this worker if a task runs past its
// time limit.
import { runTask, putFile } from "./task.js";
import { compileP3 } from "./p3.js";

let core = null, comp = null;
onmessage = async ({ data: m }) => {
  try {
    let r;
    if (m.op === "init") {
      core = await WebAssembly.compile(m.core);
      comp = await compileP3(m.bundle);
      r = true;
    } else if (m.op === "run") {
      r = await runTask(core, comp, m.argv, { stdin: m.stdin, disk: m.disk, limits: m.limits });
    } else if (m.op === "put") {
      r = await putFile(core, m.disk, m.path, m.data, m.append);
    }
    postMessage({ id: m.id, r });
  } catch (e) {
    postMessage({ id: m.id, err: String(e && e.message || e) });
  }
};
