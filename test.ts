import * as m from "ts-mls";
import assert from "node:assert/strict";
import { open } from "./crypto.ts";

const room = async () => {
  const [ana, bo, cy] = await Promise.all(["ana", "bo", "cy"].map(open));
  await ana.createRoom("den");
  return { ana, bo, cy };
};

Deno.test("invite, chat, remove", async () => {
  const { ana, bo, cy } = await room();
  const first = await ana.invite(await bo.keyPackage());
  assert.equal(await bo.join(first.welcome, ana.fingerprint()), true);
  assert.equal((await ana.receive(await bo.encrypt("hi")))?.text, "hi");
  assert.equal((await bo.receive(await ana.encrypt("yo")))?.text, "yo");

  const second = await ana.invite(await cy.keyPackage());
  await bo.receive(second.commit);
  assert.equal(await cy.join(second.welcome, ana.fingerprint()), true);

  const removal = await ana.remove(bo.fingerprint());
  await cy.receive(removal);
  await assert.rejects(bo.receive(removal), /removed/);
  const later = await ana.encrypt("bo is gone");
  assert.equal((await cy.receive(later))?.text, "bo is gone");
  await assert.rejects(bo.receive(later));
});

Deno.test("an invite from a removed member is refused", async () => {
  const { ana, bo } = await room();

  // Mallory drives ts-mls directly, so she can ignore the app's rules
  const cipherSuite = await m.getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519");
  const context = { cipherSuite, authService: m.unsafeTestingAuthenticationService };
  const mal = await m.generateKeyPackage({
    credential: { credentialType: m.defaultCredentialTypes.basic, identity: new TextEncoder().encode("mal") },
    cipherSuite,
  });
  const decode = (data: Uint8Array): any => m.decode(m.mlsMessageDecoder, data);
  const pack = (msg: any) => m.encode(m.mlsMessageEncoder, msg);
  const invite = await ana.invite(
    pack({ version: m.protocolVersions.mls10, wireformat: m.wireformats.mls_key_package, keyPackage: mal.publicPackage }),
  );
  const state = await m.joinGroup({
    context, welcome: decode(invite.welcome.slice(64)).welcome,
    keyPackage: mal.publicPackage, privateKeys: mal.privatePackage,
  });
  await ana.remove(ana.members()[1].fingerprint);

  const proposal = await m.processKeyPackage({ context, state, keyPackage: decode(await bo.keyPackage()).keyPackage });
  const rogue: any = await m.createCommit({ context, state, extraProposals: [proposal], ratchetTreeExtension: true });
  const welcome = pack(rogue.welcome);
  const signature = await cipherSuite.signature.sign(
    mal.privatePackage.signaturePrivateKey, new Uint8Array([...new TextEncoder().encode("jutella welcome v1"), ...welcome]),
  );
  // Both a junk signature and Mallory's own must fail
  for (const sig of [new Uint8Array(64), signature]) {
    await assert.rejects(bo.join(new Uint8Array([...sig, ...welcome]), ana.fingerprint()), /not signed/);
  }

  // Bo can still accept the real invite
  const real = await ana.invite(await bo.keyPackage());
  assert.equal(await bo.join(real.welcome, ana.fingerprint()), true);
});

Deno.test("old-epoch messages are dropped", async () => {
  const { ana, bo, cy } = await room();
  await bo.join((await ana.invite(await bo.keyPackage())).welcome, ana.fingerprint());

  // Held back until Cy has taken over Bo's leaf
  const held = await bo.encrypt("held");
  await ana.remove(bo.fingerprint());
  // Bo never saw the removal and keeps sending
  const late = await bo.encrypt("still here");
  await assert.rejects(ana.receive(late), /old epoch/);
  await ana.invite(await cy.keyPackage());
  await assert.rejects(ana.receive(held), /old epoch/);
});

Deno.test("relay limits room size", async () => {
  const relay = new Deno.Command(Deno.execPath(), { args: ["run", "--allow-net", "relay.ts"], stdout: "null", stderr: "null" }).spawn();
  const sockets: WebSocket[] = [];
  try {
    for (let i = 0; i < 50; i++) {
      try { await fetch("http://127.0.0.1:8765").then((r) => r.body?.cancel()); break; }
      catch { await new Promise((done) => setTimeout(done, 100)); }
    }
    const connect = async () => {
      const ws = new WebSocket("ws://127.0.0.1:8765");
      sockets.push(ws);
      await new Promise((done) => ws.onopen = done);
      ws.send(JSON.stringify({ room: "den" }));
      return ws;
    };
    for (let i = 0; i < 32; i++) await connect();
    await new Promise((done) => setTimeout(done, 200));
    const extra = await connect();
    const code = await new Promise((done) => extra.onclose = (e) => done(e.code));
    assert.equal(code, 1008);
  } finally {
    await Promise.all(sockets.map((ws) => ws.readyState === WebSocket.CLOSED ? null : new Promise((done) => { ws.onclose = done; ws.close(); })));
    relay.kill();
    await relay.status;
  }
});
