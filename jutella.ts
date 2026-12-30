// jutella.ts: experimental, not audited
// deno run --allow-net jutella.ts --name ana --room den --create
// deno run --allow-net jutella.ts --name bo  --room den --creator <ana's fingerprint>
import { parseArgs } from "node:util";
import { createInterface } from "node:readline";
import { Buffer } from "node:buffer";
import process from "node:process";

/** All the chat knows about MLS. Each backend exports open(name): Promise<Mls>. */
export interface Mls {
  fingerprint(): string;
  members(): { name: string; fingerprint: string }[];
  keyPackage(): Promise<Uint8Array>;
  createRoom(room: string): Promise<void>;
  inspect(keyPackage: Uint8Array): Promise<{ name: string; fingerprint: string }>;
  invite(keyPackage: Uint8Array): Promise<{ commit: Uint8Array; welcome: Uint8Array }>;
  join(welcome: Uint8Array, creator: string): Promise<boolean>; // false: meant for someone else
  remove(fingerprint: string): Promise<Uint8Array>; // returns a commit
  encrypt(text: string): Promise<Uint8Array>;
  receive(data: Uint8Array): Promise<{ from: string; fingerprint: string; text: string } | null>; // null: commit
}

const BACKENDS: Record<string, () => Promise<{ open(name: string): Promise<Mls> }>> = {
  "ts-mls": () => import("./crypto.ts"), // add "openmls" here once its wrapper exists
};

const { values: args } = parseArgs({
  args: Deno.args,
  options: {
    name: { type: "string" },
    room: { type: "string" },
    create: { type: "boolean", default: false },
    creator: { type: "string" },
    mls: { type: "string", default: "ts-mls" },
    relay: { type: "string", default: "ws://127.0.0.1:8765" },
  },
});
if (!args.name || !args.room || (!args.create && !args.creator) || !Object.hasOwn(BACKENDS, args.mls)) {
  console.error("usage: jutella --name N --room R (--create | --creator FINGERPRINT) [--mls ts-mls] [--relay URL]");
  Deno.exit(1);
}

const mls: Mls = await (await BACKENDS[args.mls]()).open(args.name);
let joined = args.create;
if (joined) await mls.createRoom(args.room);

// Strip control characters so nobody can send terminal escape codes
const clean = (s: string) => s.replace(/\p{C}/gu, "");
const pending: Uint8Array[] = []; // key packages waiting for approval

// Run a membership change, then say who came and went
const announce = async <T>(change: () => Promise<T>): Promise<T> => {
  const before = mls.members();
  const result = await change();
  const after = mls.members();
  const missing = (from: typeof before, p: typeof before[number]) => !from.some((q) => q.fingerprint === p.fingerprint);
  for (const p of after.filter((p) => missing(before, p))) console.log(`+ ${clean(p.name)} joined: ${p.fingerprint}`);
  for (const p of before.filter((p) => missing(after, p))) console.log(`- ${clean(p.name)} removed: ${p.fingerprint}`);
  return result;
};

// The relay contract: forward to everyone else in the room, in one order, no echo
const ws = new WebSocket(args.relay);
// Stay under the relay's rate limit (20 burst, then 1 per second), with some margin
let tokens = 10, last = Date.now();
const refill = () => {
  const now = Date.now();
  tokens = Math.min(10, tokens + (now - last) / 1100);
  last = now;
};
const pace = async () => {
  for (refill(); tokens < 2; refill()) await new Promise((done) => setTimeout(done, 200));
};
const send = (type: string, data?: Uint8Array) => {
  refill();
  tokens--;
  ws.send(JSON.stringify({ v: 2, room: args.room, type, data: data && Buffer.from(data).toString("base64") }));
};

// MLS state changes must happen one at a time
let queue: Promise<unknown> = Promise.resolve();
const serial = (job: () => Promise<void>) =>
  queue = queue.then(job).catch((e) => console.error("!", clean(String(e.message ?? e))));

ws.onopen = () =>
  serial(async () => {
    send("hello");
    console.log(`backend: ${args.mls}\nyour fingerprint: ${mls.fingerprint()}`);
    if (joined) console.log(`joiners need: --creator ${mls.fingerprint().replaceAll(" ", "")}`);
    if (!joined) {
      send("keypackage", await mls.keyPackage());
      console.log("waiting for an invite...");
    }
  });

ws.onmessage = (event) =>
  serial(async () => {
    const msg = JSON.parse(event.data);
    if (msg.v !== 2) throw new Error("protocol mismatch, please upgrade");
    const data = new Uint8Array(Buffer.from(msg.data ?? "", "base64"));

    if (msg.type === "keypackage" && args.create) {
      const who = await mls.inspect(data);
      const n = pending.push(data) - 1;
      console.log(`${clean(who.name)} wants in: ${who.fingerprint}\ncheck it with them, then /invite ${n}`);
    } else if (msg.type === "welcome" && !joined) {
      joined = await mls.join(data, args.creator!);
      if (joined) {
        console.log("joined. Check these fingerprints with their owners:");
        for (const p of mls.members()) console.log(`  ${clean(p.name)}: ${p.fingerprint}`);
      }
    } else if ((msg.type === "commit" || msg.type === "message") && joined) {
      const m = await announce(() => mls.receive(data));
      if (m) console.log(`${clean(m.from)} [${m.fingerprint.slice(0, 4)}]: ${clean(m.text)}`);
    }
  });

ws.onclose = () => {
  console.log("disconnected");
  Deno.exit(0);
};

const lines = createInterface({ input: process.stdin });

// Only the room creator changes membership, so commits never collide
for await (const line of lines) {
  await pace(); // outside the queue, so incoming messages keep flowing
  await serial(async () => {
    const [cmd, ...rest] = line.split(" ");
    const arg = rest.join("");
    if (!joined || ws.readyState !== WebSocket.OPEN) throw new Error("not in the room yet");

    if (cmd === "/invite" && args.create) {
      const kp = /^\d+$/.test(arg) ? pending[Number(arg)] : undefined; // Number("") is 0
      if (!kp) throw new Error("no such request");
      const { commit, welcome } = await announce(() => mls.invite(kp));
      send("commit", commit);
      send("welcome", welcome);
      delete pending[Number(arg)];
    } else if (cmd === "/remove" && args.create) {
      send("commit", await announce(() => mls.remove(arg)));
    } else if (cmd.startsWith("/")) {
      throw new Error("unknown or creator-only command");
    } else if (line) {
      send("message", await mls.encrypt(line));
    }
  });
}
ws.close();
