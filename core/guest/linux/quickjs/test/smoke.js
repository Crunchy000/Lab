// QuickJS on the core: the parts a script uses, each printing one line
// that guest/quickjs.sh looks for.
import * as std from "std";
import * as os from "os";

const t0 = Date.now();
print("js: version", typeof std.evalScript, os.platform);
const motd = std.loadFile("/etc/motd");
print("js: base file", motd !== null && motd.length > 0);
os.mkdir("/tmp");
os.mkdir("/tmp/js");
let f = std.open("/tmp/js/a.txt", "w");
for (let i = 0; i < 1000; i++) f.puts("line\n");
f.close();
os.rename("/tmp/js/a.txt", "/tmp/js/b.txt");
const [st] = os.stat("/tmp/js/b.txt");
print("js: overlay", st.size, JSON.stringify(os.readdir("/tmp/js")[0].filter(n => n[0] !== ".").sort()));
let s = 0;
for (let i = 0; i < 1000000; i++) s += i % 7;
print("js: loop", s);
print("js: json", JSON.stringify({ k: [1, 2], re: "abc".replace(/b/, "x"), big: (2n ** 64n).toString() }));
const order = [];
Promise.resolve().then(() => order.push("micro"));
os.setTimeout(() => {
  order.push("timer");
  print("js: timers", order.join(","));
  print("js: done in", Date.now() - t0, "ms");
}, 20);
