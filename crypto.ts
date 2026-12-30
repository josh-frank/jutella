// The only file that knows about ts-mls
import * as m from "ts-mls";
import { createHash } from "node:crypto";
import type { Mls } from "./jutella.ts";

const utf8 = (s: string) => new TextEncoder().encode(s);
const text = (b: Uint8Array) => new TextDecoder().decode(b);
const print = (key: Uint8Array) => createHash("sha256").update(key).digest("hex").slice(0, 32).match(/.{4}/g)!.join(" ");
const compact = (fingerprint: string) => fingerprint.replace(/\s/g, "").toLowerCase();
const who = (leaf: any) => ({ name: text(leaf.credential.identity), fingerprint: print(leaf.signaturePublicKey) });
const pack = (msg: any) => m.encode(m.mlsMessageEncoder, msg);
// What the creator signs: a fixed label, then the welcome
const signed = (welcome: Uint8Array) => new Uint8Array([...utf8("jutella welcome v1"), ...welcome]);
const SIGNATURE = 64; // Ed25519
function unpack(data: Uint8Array): any {
  const msg = m.decode(m.mlsMessageDecoder, data);
  if (!msg) throw new Error("undecodable message");
  return msg;
}

export async function open(name: string): Promise<Mls> {
  const cipherSuite = await m.getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519");
  // Accepts any credential: trust comes from people comparing fingerprints
  const context = { cipherSuite, authService: m.unsafeTestingAuthenticationService };
  const me = await m.generateKeyPackage({
    credential: { credentialType: m.defaultCredentialTypes.basic, identity: utf8(name) },
    cipherSuite,
  });
  let state: m.ClientState;

  // Leaves sit at even positions in the tree
  const leaves = () =>
    state.ratchetTree.flatMap((node: any, i: number) =>
      i % 2 === 0 && node ? [{ index: i / 2, ...who(node.leaf) }] : []
    );
  async function commit(proposal: m.Proposal) {
    const result = await m.createCommit({ context, state, extraProposals: [proposal], ratchetTreeExtension: true });
    state = result.newState;
    result.consumed.forEach(m.zeroOutUint8Array);
    return result;
  }

  return {
    fingerprint: () => who(me.publicPackage.leafNode).fingerprint,
    members: () => leaves(),
    keyPackage: async () =>
      pack({ version: m.protocolVersions.mls10, wireformat: m.wireformats.mls_key_package, keyPackage: me.publicPackage }),
    createRoom: async (room) => {
      state = await m.createGroup({
        context, groupId: utf8(room), keyPackage: me.publicPackage, privateKeyPackage: me.privatePackage,
      });
    },
    inspect: async (data) => who(unpack(data).keyPackage.leafNode),
    invite: async (data) => {
      const proposal = await m.processKeyPackage({ context, state, keyPackage: unpack(data).keyPackage });
      const result = await commit(proposal);
      const welcome = pack(result.welcome);
      const signature = await cipherSuite.signature.sign(me.privatePackage.signaturePrivateKey, signed(welcome));
      return { commit: pack(result.commit), welcome: new Uint8Array([...signature, ...welcome]) };
    },
    join: async (data, creator) => {
      const signature = data.slice(0, SIGNATURE), welcome = data.slice(SIGNATURE);
      let joined: m.ClientState;
      try {
        joined = await m.joinGroup({
          context, welcome: unpack(welcome).welcome, keyPackage: me.publicPackage, privateKeys: me.privatePackage,
        });
      } catch {
        return false; // not addressed to us, or invalid
      }
      const first: any = joined.ratchetTree[0];
      if (!first || compact(who(first.leaf).fingerprint) !== compact(creator)) {
        throw new Error("ignored an invite to a room not created by --creator");
      }
      // Being in the tree is not enough: the creator must have sent this invite
      if (!await cipherSuite.signature.verify(first.leaf.signaturePublicKey, signed(welcome), signature)) {
        throw new Error("ignored an invite not signed by --creator");
      }
      state = joined;
      return true;
    },
    remove: async (fingerprint) => {
      const target = leaves().find((l) => compact(l.fingerprint) === compact(fingerprint));
      if (!target) throw new Error("no member with that fingerprint (give all of it)");
      const result = await commit({ proposalType: m.defaultProposalTypes.remove, remove: { removed: target.index } });
      return pack(result.commit);
    },
    encrypt: async (line) => {
      const result = await m.createApplicationMessage({ context, state, message: utf8(line) });
      state = result.newState;
      result.consumed.forEach(m.zeroOutUint8Array);
      return pack(result.message);
    },
    receive: async (data) => {
      // Only the creator (leaf 0) may change membership
      const callback: m.IncomingMessageCallback = (i) =>
        i.kind === "commit" && i.senderLeafIndex === 0 ? "accept" : "reject";
      // ts-mls can still decrypt recent epochs, but their leaf numbers may belong to
      // someone else by now, or to a removed member. Only take the current epoch.
      const msg = unpack(data);
      if (msg.privateMessage && msg.privateMessage.epoch !== state.groupContext.epoch) {
        throw new Error("dropped a message from an old epoch");
      }
      const result = await m.processMessage({ context, state, message: msg, callback });
      state = result.newState;
      result.consumed.forEach(m.zeroOutUint8Array);
      if (state.groupActiveState.kind === "removedFromGroup") throw new Error("you were removed from the room");
      if (result.kind !== "applicationMessage") {
        if (result.actionTaken === "reject") throw new Error("rejected a membership change not made by the creator");
        return null;
      }
      const from = leaves().find((l) => l.index === result.senderLeafIndex);
      return { from: from?.name ?? "?", fingerprint: from?.fingerprint ?? "?", text: text(result.message) };
    },
  };
}
