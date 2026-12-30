import { describe, expect, it } from "vitest";
import { canonicalJson } from "../src/canonical.js";
import { generateParentEcdsa, signEcdsaP256, signMlDsa65 } from "../src/hybrid-sig.js";
import {
  buildAnchorEnvelope,
  completePayload,
  memoryAnchorCache,
  ROGUE_REINSTALL,
  verifyIpfsLock,
} from "../src/ipfs-lock.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

/**
 * Shared 10-scenario IPFS T5 matrix (S1, S1b, S2, R1-R7), identical across macOS, Windows, Android and iOS.
 * Authoritative rule: the cached-parent signature check authorizes only the rotation anchor (the direct successor
 * of the cached anchor). Any later live anchor that declares a new parent must verify under the new parent keys.
 */
const issued = 1_700_000_000;

function makeParent() {
  return { ecdsa: generateParentEcdsa(), ml: ml_dsa65.keygen() };
}
type HybridParent = ReturnType<typeof makeParent>;

function anchor(epoch: number, prevCid: string | null, declaredParent: HybridParent, signer: HybridParent = declaredParent) {
  const payload = completePayload({
    domain: "example.com",
    parentPub: declaredParent.ecdsa.publicKey,
    parentMlDsa: declaredParent.ml.publicKey,
    childPubFp: "bb".repeat(32),
    epSha3: "cc".repeat(32),
    epoch,
    issuedAt: issued + epoch,
    expiresAt: issued + 100_000,
    prevCid,
  });
  const message = new TextEncoder().encode(canonicalJson(payload));
  const built = buildAnchorEnvelope(payload, signEcdsaP256(signer.ecdsa.privateKey, message), signMlDsa65(signer.ml.secretKey, message));
  return { ...built, payload };
}
type Anchor = ReturnType<typeof anchor>;

function cacheFor(first: Anchor) {
  const cache = memoryAnchorCache();
  cache.set("example.com", {
    cid: first.cid,
    parent_pub_fp: first.payload.parent_pub_fp,
    epoch: first.payload.epoch,
    expires_at: issued + 100_000,
    issued_at: issued + 1,
    parent_ecdsa_pk: Buffer.from(first.payload.parent_pub_b64, "base64").toString("hex"),
    parent_mldsa_pk: Buffer.from(first.payload.parent_mldsa65_pub_b64, "base64").toString("hex"),
  });
  return cache;
}

function store(anchors: Anchor[]) {
  return async (url: string) => {
    for (const a of anchors) if (url.includes(a.cid)) return a.bytes;
    return null;
  };
}

/** Every source (gateways and the origin well-known path) answers older-CID requests with the CURRENT live anchor. */
function currentOnly(live: Anchor) {
  return async () => live.bytes;
}

/** The first sources return the current anchor for an older CID; only a later gateway (ipfs.io) holds the matching copy. */
function laterSourceHolds(live: Anchor, older: Anchor[]) {
  return async (url: string) => {
    for (const a of older) {
      if (url.includes(a.cid)) return url.includes("ipfs.io") ? a.bytes : live.bytes;
    }
    if (url.includes(live.cid)) return live.bytes;
    return null;
  };
}

function verify(live: Anchor, liveParent: HybridParent, cache: ReturnType<typeof memoryAnchorCache>, fetchBytes: (url: string) => Promise<Uint8Array | null>) {
  return verifyIpfsLock({
    dns: { ipfsCid: live.cid, ipfsExp: live.payload.expires_at, ipfsEpoch: live.payload.epoch },
    live: {
      domain: "example.com",
      parentPubFp: live.payload.parent_pub_fp,
      childPubFp: live.payload.child_pub_fp,
      epSha3: live.payload.ep_sha3,
      parent: { ecdsaPk: liveParent.ecdsa.publicKey, mldsaPk: liveParent.ml.publicKey },
      port: 443,
    },
    cache,
    now: issued + 100,
    fetchBytes,
  });
}

describe("Shared IPFS T5 matrix (S1, S1b, S2, R1-R7)", () => {
  it("S1: same parent epoch 1 -> 3 is accepted when the intermediate is reachable", async () => {
    const p = makeParent();
    const a1 = anchor(1, null, p);
    const a2 = anchor(2, a1.cid, p);
    const a3 = anchor(3, a2.cid, p);
    const r = await verify(a3, p, cacheFor(a1), store([a2, a3]));
    expect(r.outcome).toBe("verified");
  });

  it("S1b: same parent epoch 1 -> 3 is accepted when the first source answers the older CID with the current anchor", async () => {
    const p = makeParent();
    const a1 = anchor(1, null, p);
    const a2 = anchor(2, a1.cid, p);
    const a3 = anchor(3, a2.cid, p);
    const r = await verify(a3, p, cacheFor(a1), laterSourceHolds(a3, [a2]));
    expect(r.outcome).toBe("verified");
    const r2 = await verify(a3, p, cacheFor(a1), currentOnly(a3));
    expect(r2.outcome).toBe("verified");
  });

  it("S2: same parent direct epoch 1 -> 2 is accepted", async () => {
    const p = makeParent();
    const a1 = anchor(1, null, p);
    const a2 = anchor(2, a1.cid, p);
    const r = await verify(a2, p, cacheFor(a1), store([a2]));
    expect(r.outcome).toBe("verified");
  });

  it("R1: rotated parent epoch 1 -> 3 is accepted when the rotation anchor is signed by the cached parent and the live anchor by the new parent", async () => {
    const oldP = makeParent();
    const newP = makeParent();
    const a1 = anchor(1, null, oldP);
    const a2 = anchor(2, a1.cid, newP, oldP);
    const a3 = anchor(3, a2.cid, newP);
    const r = await verify(a3, newP, cacheFor(a1), store([a2, a3]));
    expect(r.reason).toBeNull();
    expect(r.outcome).toBe("verified");
    const later = await verify(a3, newP, cacheFor(a1), laterSourceHolds(a3, [a2]));
    expect(later.outcome).toBe("verified");
  });

  it("R2: rotated parent epoch 1 -> 3 is rejected when the live anchor declares the new parent but is signed by the old parent", async () => {
    const oldP = makeParent();
    const newP = makeParent();
    const a1 = anchor(1, null, oldP);
    const a2 = anchor(2, a1.cid, newP, oldP);
    const a3 = anchor(3, a2.cid, newP, oldP);
    const cache = cacheFor(a1);
    const r = await verify(a3, newP, cache, store([a2, a3]));
    expect(r.outcome).toBe("failed");
    expect(cache.get("example.com")?.cid).toBe(a1.cid);
  });

  it("R3: rotated parent is rejected when the rotation anchor is not signed by the cached parent", async () => {
    const oldP = makeParent();
    const newP = makeParent();
    const a1 = anchor(1, null, oldP);
    const a2 = anchor(2, a1.cid, newP);
    const a3 = anchor(3, a2.cid, newP);
    const r = await verify(a3, newP, cacheFor(a1), store([a2, a3]));
    expect(r.outcome).toBe("failed");
    expect(r.reason).toBe(ROGUE_REINSTALL);
  });

  it("R4: rotated parent is rejected when the intermediate rotation anchor is unreachable", async () => {
    const oldP = makeParent();
    const newP = makeParent();
    const a1 = anchor(1, null, oldP);
    const a2 = anchor(2, a1.cid, newP, oldP);
    const a3 = anchor(3, a2.cid, newP);
    const r = await verify(a3, newP, cacheFor(a1), currentOnly(a3));
    expect(r.outcome).toBe("failed");
    expect(r.reason).toBe(ROGUE_REINSTALL);
  });

  it("R5: direct rotation epoch 1 -> 2 signed by the cached parent is accepted", async () => {
    const oldP = makeParent();
    const newP = makeParent();
    const a1 = anchor(1, null, oldP);
    const a2 = anchor(2, a1.cid, newP, oldP);
    const r = await verify(a2, newP, cacheFor(a1), store([a2]));
    expect(r.outcome).toBe("verified");
  });

  it("R6: direct rotation epoch 1 -> 2 signed only by the new parent is rejected", async () => {
    const oldP = makeParent();
    const newP = makeParent();
    const a1 = anchor(1, null, oldP);
    const a2 = anchor(2, a1.cid, newP);
    const r = await verify(a2, newP, cacheFor(a1), store([a2]));
    expect(r.outcome).toBe("failed");
    expect(r.reason).toBe(ROGUE_REINSTALL);
  });

  it("R7: epoch rollback and same-epoch equivocation are rejected", async () => {
    const p = makeParent();
    const a3 = anchor(3, null, p);
    const a1 = anchor(1, a3.cid, p);
    const rollback = await verify(a1, p, cacheFor(a3), store([a1]));
    expect(rollback.outcome).toBe("failed");
    expect(rollback.reason).toContain("rollback");
    const a3b = anchor(3, "b" + "d".repeat(58), p);
    const equiv = await verify(a3b, p, cacheFor(a3), store([a3b]));
    expect(equiv.outcome).toBe("failed");
    expect(equiv.reason).toContain("equivocation");
  });
});
