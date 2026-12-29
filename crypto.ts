// The only file that knows about ts-mls
import * as m from "ts-mls";
import { createHash } from "node:crypto";
import type { Mls } from "./jutella.ts";

const utf8 = (s: string) => new TextEncoder().encode(s);
const text = (b: Uint8Array) => new TextDecoder().decode(b);
const print = (key: Uint8Array) => createHash("sha256").update(key).digest("hex").slice(0, 32).match(/.{4}/g)!.join(" ");
const who = (leaf: any) => ({ name: text(leaf.credential.identity), fingerprint: print(leaf.signaturePublicKey) });
const pack = (msg: any) => m.encode(m.mlsMessageEncoder, msg);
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
      return { commit: pack(result.commit), welcome: pack(result.welcome) };
    },
    join: async (data) => {
      try {
        state = await m.joinGroup({
          context, welcome: unpack(data).welcome, keyPackage: me.publicPackage, privateKeys: me.privatePackage,
        });
        return true;
      } catch {
        return false; // not addressed to us, or invalid
      }
    },
    remove: async (fingerprint) => {
      const target = leaves().find((l) => l.fingerprint.replaceAll(" ", "").startsWith(fingerprint));
      if (!fingerprint || !target) throw new Error("no member with that fingerprint");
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
      const result = await m.processMessage({ context, state, message: unpack(data) });
      state = result.newState;
      result.consumed.forEach(m.zeroOutUint8Array);
      if (state.groupActiveState.kind === "removedFromGroup") throw new Error("you were removed from the room");
      if (result.kind !== "applicationMessage") return null;
      const from = leaves().find((l) => l.index === result.senderLeafIndex);
      return { from: from?.name ?? "?", text: text(result.message) };
    },
  };
}
