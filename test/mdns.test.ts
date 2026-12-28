import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createSocket } from "node:dgram";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ccSanitized, hostC, linuxC } from "../../../host/testing.ts";
import { tmpDir } from "../../../host/leftovers.ts";
import manifest from "../mod.json" with { type: "json" };
import contract from "../contract.json" with { type: "json" };

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = resolve(HERE, "../src/mdns");
const SDK = resolve(HERE, "../../../device/sdk");
const GEN = resolve(HERE, "../gen");
const TMP = tmpDir("network-mdns-");
const DRIVER = join(TMP, "mdns_driver");
const PROGRAM = join(TMP, "network_mdns");
const FLAGS = ["-O1", "-Wall", "-Wextra", "-Werror", "-std=gnu11", "-DTG_MDNS_HOST_TEST", "-I", SDK, "-I", GEN, "-I", SRC];

hostC.before(() => ccSanitized(DRIVER, join(HERE, "mdns_driver.c"), [...FLAGS, join(SRC, "packet.c")]));
linuxC.before(() => execFileSync("cc", [...FLAGS, "-o", PROGRAM, ...["main.c", "daemon.c", "packet.c"].map((f) => join(SRC, f))]));
hostC.after(() => rmSync(TMP, { recursive: true, force: true }));

hostC.test("packets: A, AAAA (NSEC), QU, legacy, compression, malformed input and announcements", () => {
  assert.equal(execFileSync(DRIVER, { encoding: "utf8" }).trim(), "ok");
});

hostC.test("the build lists the program and its switch, and the contract has the default name", () => {
  assert.deepEqual(manifest.build.bins.network_mdns.src, ["src/mdns/*.c"]);
  const entry = manifest.menu.find((m) => m.run === "network_mdns");
  assert.deepEqual([entry?.kind, entry?.args, entry?.state], ["toggle", ["toggle"], `network/${contract.mdns.state_file}`]);
  assert.equal(manifest.config.hostname.default, contract.mdns.hostname_auto);
  assert.ok(contract.mdns.hostname_max <= 63);
});

// the id of this serial number (a salted hash, see mdns_driver.c), and the name it makes
const SERIAL = "TESTSERIAL123";
const ID = "ddbde1";
const DEFAULT = `${contract.mdns.hostname_prefix}-${ID}`;
const INSTANCE = (host: string) => `${host}.${contract.mdns.service}.local`;

interface Env { run: string; conf: string; data: string; env: NodeJS.ProcessEnv }
let seq = 0;

async function freePort(): Promise<number> {
  const s = createSocket("udp4");
  await new Promise<void>((ok) => s.bind(0, "127.0.0.1", ok));
  const port = s.address().port;
  s.close();
  return port;
}

async function fixture(conf: string): Promise<Env> {
  const root = join(TMP, `r${seq++}`);
  const run = join(root, "run");
  mkdirSync(run, { recursive: true });
  const data = join(root, "data");
  mkdirSync(data);
  const confFile = join(root, "network.conf");
  writeFileSync(confFile, conf);
  const port = String(await freePort());
  return { run, conf: confFile, data, env: { PATH: process.env.PATH, TG_RUN_DIR: run, TG_DATA_DIR: data, TG_CONFIG_FILE: confFile, TG_MDNS_PORT: port, TG_MDNS_LOOPBACK: "1", TG_MDNS_SERIAL: SERIAL } };
}

const port = (e: Env) => Number(e.env.TG_MDNS_PORT);
const stateFile = (e: Env) => join(e.run, contract.mdns.state_file);
const stateText = (e: Env) => (existsSync(stateFile(e)) ? readFileSync(stateFile(e), "utf8") : "");

async function until(what: string, ok: () => boolean, ms = 8000) {
  for (let end = Date.now() + ms; !ok(); await sleep(50)) if (Date.now() > end) assert.fail(`timed out: ${what}`);
}

function queryPacket(name: string, type: number): Buffer {
  const labels = name.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(type, 0);
  tail.writeUInt16BE(1, 2);
  const head = Buffer.alloc(12);
  head.writeUInt16BE(0x4242, 0);
  head.writeUInt16BE(1, 4);
  return Buffer.concat([head, ...labels, Buffer.from([0]), tail]);
}

interface Reply { id: number; answers: number; additional: number; types: number[]; address?: string; ttl?: number; txt?: string[]; port?: number }

function parse(m: Buffer, query: Buffer): Reply {
  const skipName = (o: number) => { while (m[o]) o += 1 + m[o]!; return o + 1; };
  let o = query.length;                 // the echoed question
  const reply: Reply = { id: m.readUInt16BE(0), answers: m.readUInt16BE(6), additional: m.readUInt16BE(10), types: [] };
  for (let i = 0; i < reply.answers + reply.additional; i++) {
    o = skipName(o);
    const type = m.readUInt16BE(o);
    reply.types.push(type);
    if (type === 1) { reply.address = [...m.subarray(o + 10, o + 14)].join("."); reply.ttl = m.readUInt32BE(o + 4); }
    if (type === 33) reply.port = m.readUInt16BE(o + 14);
    if (type === 16) {
      reply.txt = [];
      for (let k = o + 10; k < o + 10 + m.readUInt16BE(o + 8); k += 1 + m[k]!) reply.txt.push(m.subarray(k + 1, k + 1 + m[k]!).toString());
    }
    o += 10 + m.readUInt16BE(o + 8);
  }
  return reply;
}

/** A legacy query (this socket's port is not the mDNS one): the unicast reply, or null when nothing answers. */
async function ask(e: Env, name: string, type = 1, wait = 600): Promise<Reply | null> {
  const s = createSocket("udp4");
  const q = queryPacket(name, type);
  try {
    return await new Promise<Reply | null>((done) => {
      const t = setTimeout(() => done(null), wait);
      s.on("message", (m) => { clearTimeout(t); done(parse(m, q)); });
      s.send(q, port(e), "127.0.0.1");
    });
  } finally {
    s.close();
  }
}

const spawned: ChildProcess[] = [];
linuxC.after(() => { for (const p of spawned) p.kill("SIGKILL"); });

function responder(e: Env): ChildProcess {
  const p = spawn(PROGRAM, ["run"], { env: e.env, stdio: ["ignore", "ignore", "pipe"] });
  spawned.push(p);
  return p;
}

const exited = (p: ChildProcess) => new Promise<number | null>((done) => (p.exitCode !== null ? done(p.exitCode) : p.once("exit", done)));

linuxC.test("the responder answers for the configured name on an interface, with its own address, IPv4 only", async () => {
  const e = await fixture("hostname=Probe-A\n");
  const p = responder(e);
  await until("the state file", () => stateText(e).includes("hostname="));
  const state = stateText(e);
  assert.match(state, new RegExp(`^pid=${p.pid}$`, "m"));
  assert.match(state, /^start=\d+$/m);
  assert.match(state, /^hostname=Probe-A\.local$/m);
  assert.match(state, /^interface=lo\t127\.0\.0\.1$/m);

  const a = await ask(e, "probe-a.local");
  assert.deepEqual([a?.id, a?.answers, a?.address, a?.ttl], [0x4242, 1, "127.0.0.1", 10]);
  const six = await ask(e, "PROBE-A.local", 28);
  assert.deepEqual([six?.types, six?.address], [[47, 1], "127.0.0.1"], "AAAA: NSEC says there is none, the A comes along");
  assert.equal(await ask(e, "other.local"), null);
  assert.equal(await ask(e, "probe-a.example"), null);
  assert.equal(await ask(e, "probe-a.local", 16), null);

  p.kill("SIGTERM");
  assert.equal(await exited(p), 0);
  assert.ok(!existsSync(stateFile(e)), "the state file goes with it");
});

linuxC.test("the hostname applies live: a new name replaces the old, empty idles, a malformed one is the default", async () => {
  const e = await fixture("hostname=first\n");
  const p = responder(e);
  await until("answering", () => stateText(e).includes("hostname=first.local"));
  assert.ok(await ask(e, "first.local"));

  writeFileSync(e.conf, "mode=join\nhostname=second\n");
  await until("the new name", () => stateText(e).includes("hostname=second.local"));
  assert.ok(await ask(e, "second.local"));
  assert.equal(await ask(e, "first.local"), null);

  writeFileSync(e.conf, "hostname=\n");
  await until("idle", () => /^value=Idle$/m.test(stateText(e)));
  assert.doesNotMatch(stateText(e), /hostname=/);
  assert.equal(await ask(e, "second.local"), null);
  assert.equal(await ask(e, `${DEFAULT}.local`), null);

  writeFileSync(e.conf, "hostname=not a name\n");
  await until("the default", () => stateText(e).includes(`hostname=${DEFAULT}.local`));
  assert.ok(await ask(e, `${DEFAULT}.local`));
  assert.equal(await ask(e, "tinkerglass.local"), null, "the default carries the id");

  writeFileSync(e.conf, "hostname=zzz\n");
  await until("another name", () => stateText(e).includes("hostname=zzz.local"));
  writeFileSync(e.conf, `hostname=${contract.mdns.hostname_auto}\n`);
  await until("auto is the default", () => stateText(e).includes(`hostname=${DEFAULT}.local`));

  writeFileSync(e.conf, "hostname=zzz\n");
  await until("another name", () => stateText(e).includes("hostname=zzz.local"));
  rmSync(e.conf);
  await until("the default without a file", () => stateText(e).includes(`hostname=${DEFAULT}.local`));

  p.kill("SIGTERM");
  assert.equal(await exited(p), 0);
});

linuxC.test("the log is in the run dir and says what it answers on", async () => {
  const e = await fixture("");
  const p = responder(e);
  await until("up", () => existsSync(stateFile(e)));
  p.kill("SIGTERM");
  await exited(p);
  const log = readFileSync(join(e.run, contract.mdns.log_file), "utf8");
  assert.match(log, /lo 127\.0\.0\.1: answering for tinkerglass-ddbde1\.local/);
  assert.match(log, /stopping/);
});

linuxC.test("the default name comes from a hash of the serial number, made once and kept where there is none", async () => {
  const e = await fixture("");
  assert.ok(!DEFAULT.includes(SERIAL));
  const none = { ...e.env, TG_MDNS_SERIAL: "" };
  const names = [];
  for (let i = 0; i < 2; i++) {
    const p = spawn(PROGRAM, ["run"], { env: none, stdio: "ignore" });
    spawned.push(p);
    await until("named", () => /^hostname=/m.test(stateText(e)));
    names.push(/^hostname=(.*)\.local$/m.exec(stateText(e))![1]);
    p.kill("SIGTERM");
    await exited(p);
  }
  assert.match(names[0]!, new RegExp(`^${contract.mdns.hostname_prefix}-[0-9a-f]{${contract.mdns.id_len}}$`));
  assert.equal(names[1], names[0], "the same name after a restart");
  const kept = readFileSync(join(e.data, contract.mdns.id_file), "utf8");
  assert.match(kept, /^[0-9a-f]{16}$/);
});

linuxC.test("DNS-SD: a browse lists the instance with its SRV, TXT and address; the type enumeration lists the type", async () => {
  const e = await fixture("hostname=Goggles-7\n");
  responder(e);
  await until("answering", () => stateText(e).includes("hostname=Goggles-7.local"));

  const browse = await ask(e, `${contract.mdns.service}.local`, 12);
  assert.deepEqual(browse && [browse.answers, browse.additional, browse.types], [1, 3, [12, 33, 16, 1]]);
  assert.equal(browse!.port, contract.mdns.service_port);
  assert.deepEqual(browse!.txt, ["txtvers=1", `id=${ID}`]);
  assert.equal(browse!.address, "127.0.0.1");

  const srv = await ask(e, INSTANCE("goggles-7"), 33);
  assert.deepEqual(srv && [srv.types, srv.address], [[33, 1], "127.0.0.1"]);
  assert.deepEqual((await ask(e, INSTANCE("Goggles-7"), 16))?.txt, ["txtvers=1", `id=${ID}`]);
  assert.equal(await ask(e, INSTANCE("other"), 33), null);

  const all = await ask(e, "_services._dns-sd._udp.local", 12);
  assert.deepEqual(all && [all.answers, all.additional], [1, 0]);
  assert.equal(await ask(e, "_other._tcp.local", 12), null);
});

function cli(e: Env, ...args: string[]) {
  const r = spawnSync(PROGRAM, args, { env: e.env, encoding: "utf8", timeout: 15000 });
  return { out: r.stdout.trim().split("\n"), err: r.stderr.trim(), status: r.status };
}

// a daemon whose parent is gone may wait for a reaper as a zombie: that is not running either
const alive = (pid: number) => {
  try { return !/^[^)]*\) Z/.test(readFileSync(`/proc/${pid}/stat`, "utf8")); } catch { return false; }
};

linuxC.test("up starts it in the background once, status says so, down and toggle stop it", async () => {
  const e = await fixture("hostname=switch\n");
  const up = cli(e, "up");
  assert.equal(up.status, 0, up.err);
  assert.deepEqual(up.out.slice(0, 1).concat(up.out.slice(2)), ["running=1", "changed=1"]);
  const pid = Number(up.out[1]!.slice(4));
  assert.ok(alive(pid));
  assert.match(stateText(e), new RegExp(`^pid=${pid}$`, "m"));
  assert.ok(await ask(e, "switch.local"));

  assert.deepEqual(cli(e, "up").out, ["running=1", `pid=${pid}`, "changed=0"]);
  assert.equal(cli(e, "status").out[0], "running=1");

  // the switch: pressed while it runs, it stops it
  assert.deepEqual(cli(e, "toggle").out, ["running=0", "changed=1"]);
  await until("the process is gone", () => !alive(pid), 3000);
  assert.ok(!existsSync(stateFile(e)));
  assert.deepEqual(cli(e, "status").out, ["running=0"]);
  assert.deepEqual(cli(e, "down").out, ["running=0", "changed=0"]);

  // and pressed while it does not, it starts it
  const again = cli(e, "toggle");
  assert.equal(again.out[0], "running=1", again.err);
  const second = Number(again.out[1]!.slice(4));
  assert.equal(cli(e, "down").out[1], "changed=1");
  await until("gone again", () => !alive(second), 3000);
});

linuxC.test("a state file naming another process is not a responder: down leaves it alone, up replaces it", async () => {
  const e = await fixture("hostname=stale\n");
  const start = Number(readFileSync(`/proc/${process.pid}/stat`, "utf8").replace(/^.*\) /, "").split(" ")[19]);
  writeFileSync(stateFile(e), `pid=${process.pid}\nstart=${start}\n`);
  assert.deepEqual(cli(e, "down").out, ["running=0", "changed=0"]);
  assert.ok(alive(process.pid));
  assert.deepEqual(cli(e, "status").out, ["running=0"]);
  const up = cli(e, "up");
  assert.equal(up.out[0], "running=1", up.err);
  assert.notEqual(up.out[1], `pid=${process.pid}`);
  cli(e, "down");
});

linuxC.test("run is refused while a responder runs, and leaves its state alone", async () => {
  const e = await fixture("hostname=once\n");
  const up = cli(e, "up");
  assert.equal(up.status, 0, up.err);
  const before = stateText(e);
  const run = spawnSync(PROGRAM, ["run"], { env: e.env, encoding: "utf8" });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /already running/);
  assert.equal(stateText(e), before);
  assert.ok(await ask(e, "once.local"));
  cli(e, "down");
});

linuxC.test("up fails with the reason when the port is taken, and starts nothing", async () => {
  const e = await fixture("");
  const holder = createSocket("udp4");          // without SO_REUSEADDR: ours cannot share it
  await new Promise<void>((ok) => holder.bind(port(e), "0.0.0.0", ok));
  try {
    const up = cli(e, "up");
    assert.equal(up.status, 1);
    assert.match(up.err, /cannot listen on UDP port \d+/);
    assert.ok(!existsSync(stateFile(e)));
  } finally {
    holder.close();
  }
});

linuxC.test("usage", () => {
  const e = { run: TMP, conf: "", data: TMP, env: { PATH: process.env.PATH } } as Env;
  const r = cli(e, "start");
  assert.equal(r.status, 2);
  assert.match(r.err, /usage: network_mdns up \| down \| toggle \| status \| run/);
});
