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
  const me: { publicPackage: m.KeyPackage; privatePackage?: m.PrivateKeyPackage } = await m.generateKeyPackage({
    credential: { credentialType: m.defaultCredentialTypes.basic, identity: utf8(name) },
    cipherSuite,
  });
  let state: m.ClientState;
  // Private half of the leaf key we proposed, until a commit settles it
  let proposedKey: Uint8Array | undefined;
  // Messages from before this epoch were sent to, or by, a different set of members
  let floor = 0n;

  // Leaves sit at even positions in the tree
  const leaves = () =>
    state.ratchetTree.flatMap((node: any, i: number) =>
      i % 2 === 0 && node ? [{ index: i / 2, ...who(node.leaf) }] : []
    );
  // A KeyPackage is good for one group. Once we are in it, the init key has no further use,
  // and keeping it would let anyone who reads our memory reopen a recorded welcome.
  const forgetKeyPackage = () => {
    m.zeroOutUint8Array(me.privatePackage!.initPrivateKey);
    // The leaf and signature keys live on in the group state, so only drop these references
    delete me.privatePackage;
  };
  const roster = () => leaves().map((l) => `${l.index}:${l.fingerprint}`).join();
  async function commit(proposal?: m.Proposal) {
    const before = roster();
    const extraProposals = proposal ? [proposal] : [];
    const result = await m.createCommit({ context, state, extraProposals, ratchetTreeExtension: true });
    state = result.newState;
    if (roster() !== before) floor = state.groupContext.epoch;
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
        context, groupId: utf8(room), keyPackage: me.publicPackage, privateKeyPackage: me.privatePackage!,
      });
      forgetKeyPackage();
    },
    inspect: async (data) => who(unpack(data).keyPackage.leafNode),
    invite: async (data) => {
      const proposal = await m.processKeyPackage({ context, state, keyPackage: unpack(data).keyPackage });
      const result = await commit(proposal);
      const welcome = pack(result.welcome);
      const signature = await cipherSuite.signature.sign(state.signaturePrivateKey, signed(welcome));
      return { commit: pack(result.commit), welcome: new Uint8Array([...signature, ...welcome]) };
    },
    join: async (data, creator) => {
      if (!me.privatePackage) return false; // already in a room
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
      floor = state.groupContext.epoch;
      forgetKeyPackage(); // only now: a refused invite must leave us able to take the real one
      return true;
    },
    remove: async (fingerprint) => {
      const target = leaves().find((l) => compact(l.fingerprint) === compact(fingerprint));
      if (!target) throw new Error("no member with that fingerprint (give all of it)");
      const result = await commit({ proposalType: m.defaultProposalTypes.remove, remove: { removed: target.index } });
      return pack(result.commit);
    },
    // MLS forbids sending while a proposal is waiting to be committed
    busy: () => Object.keys(state.unappliedProposals).length > 0,
    // Creator: commit fresh keys. Member: ask the creator to commit a fresh leaf key.
    refresh: async () => {
      if (state.privatePath.leafIndex === 0) return { type: "commit", data: pack((await commit()).commit) };
      if (Object.keys(state.unappliedProposals).length) return null; // one at a time
      const result = await m.createUpdateProposal({ context, state });
      state = result.newState;
      proposedKey = result.newLeafKeypair.hpkePrivateKey;
      result.consumed.forEach(m.zeroOutUint8Array);
      return { type: "proposal", data: pack(result.message) };
    },
    encrypt: async (line) => {
      const result = await m.createApplicationMessage({ context, state, message: utf8(line) });
      state = result.newState;
      result.consumed.forEach(m.zeroOutUint8Array);
      return pack(result.message);
    },
    receive: async (data) => {
      const msg = unpack(data);
      const sealed = msg.privateMessage;
      // A proposal that lost the race against a commit is dead. Its sender will try again.
      if (sealed?.contentType === m.contentTypes.proposal && sealed.epoch < state.groupContext.epoch) return null;
      // ts-mls can still decrypt recent epochs. That is only safe if the members are unchanged,
      // otherwise a leaf number may now belong to someone else, or the sender may be gone.
      if (sealed && sealed.epoch < floor) throw new Error("dropped a message from before a membership change");

      const own = state.privatePath.leafIndex;
      const privateKeys: Record<number, Uint8Array> = { ...state.privatePath.privateKeys };
      // The creator (leaf 0) alone commits. Members may only propose replacing their own key.
      const callback: m.IncomingMessageCallback = (i) => {
        if (i.kind === "proposal") {
          const { proposal, senderLeafIndex } = i.proposal;
          return proposal.proposalType === m.defaultProposalTypes.update && senderLeafIndex !== 0 ? "accept" : "reject";
        }
        if (i.senderLeafIndex !== 0) return "reject";
        // If this commit includes our update, ts-mls needs the new private key to open it.
        // It reads privateKeys after this callback returns. Leaf n is node 2n.
        const mine = i.proposals.some((p) =>
          p.proposal.proposalType === m.defaultProposalTypes.update && p.senderLeafIndex === own
        );
        if (mine && proposedKey) privateKeys[own * 2] = proposedKey;
        return "accept";
      };

      const before = roster(), epoch = state.groupContext.epoch;
      const attempt = { ...state, privatePath: { ...state.privatePath, privateKeys } };
      const result = await m.processMessage({ context, state: attempt, message: msg, callback });
      // Only adopt the trial key map if the epoch moved on
      state = result.newState.groupContext.epoch === epoch
        ? { ...result.newState, privatePath: state.privatePath }
        : result.newState;
      result.consumed.forEach(m.zeroOutUint8Array);
      if (state.groupActiveState.kind === "removedFromGroup") throw new Error("you were removed from the room");
      if (result.kind === "applicationMessage") {
        const from = leaves().find((l) => l.index === result.senderLeafIndex);
        return { from: from?.name ?? "?", fingerprint: from?.fingerprint ?? "?", text: text(result.message) };
      }
      if (result.actionTaken === "reject") throw new Error("rejected a membership change not made by the creator");
      if (state.groupContext.epoch !== epoch) {
        proposedKey = undefined;
        if (roster() !== before) floor = state.groupContext.epoch;
      } else if (own === 0 && Object.keys(state.unappliedProposals).length) {
        // Commit a member's update at once, so nobody stays blocked
        try {
          return { commit: pack((await commit()).commit) };
        } catch {
          // A bad proposal. Commit without it, which also clears it from everyone else.
          state = { ...state, unappliedProposals: {} };
          return { commit: pack((await commit()).commit) };
        }
      }
      return null;
    },
  };
}
