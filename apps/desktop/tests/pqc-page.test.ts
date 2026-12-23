import { describe, expect, it } from "vitest";
import { pqcStatusLines, renderInternalPage, type PqcPageStatus } from "../src/main/pages.js";
import { DnsEngine, ShieldEngine } from "@elysiumx2/core";

type Origin = PqcPageStatus["origins"][number];

const maroon = (sealed = 43): Origin => ({
  host: "www.nbcnews.com",
  tlsVersion: "TLSv1.3",
  fingerprint: "ab",
  state: "ACTIVE",
  mode: "UNIDIRECTIONAL",
  sealed,
  lock: { lock: "maroon", mode: "UNIDIRECTIONAL", title: "Unidirectional browser-side overlay", suite: null, ipfsLock: "Not Enabled" },
});

const certbot = (mode: string, lock: string, title: string): Origin => ({
  host: "certbot.example",
  tlsVersion: "TLSv1.3",
  fingerprint: "cd",
  state: "ACTIVE",
  mode,
  sealed: 7,
  lock: {
    lock,
    mode,
    title,
    suite: "ML-KEM + ML-DSA-65 + K_sess AEAD",
    algSuite: "ML-DSA-65",
    dnsQuorum: "3/3",
    ipfsLock: "Enabled",
    ipfsCid: "bafyexample",
    ipfsEpoch: 3,
  },
});

async function render(origins: Origin[]): Promise<string> {
  const shield = new ShieldEngine();
  return renderInternalPage(
    new URL("elysium://pqc"),
    shield,
    new DnsEngine(shield),
    { keyring: { fingerprint: "b19cf59ccbfd626293766ae9d5b74adf", mlDsa: "ML-DSA-65", slhDsa: "SLH-DSA-128s", kem: "ML-KEM-768" }, proxyPort: 1, origins },
  );
}

describe("elysium://pqc card wording", () => {
  it("maroon card shows Browser Overlay and Server Certbot status", () => {
    const html = pqcStatusLines(maroon());
    expect(html).toBe(
      "<p>Browser Overlay: Active (TLS leaf-bound · Unidirectional PQC · 43 sealed cookies)</p>" +
        "<p>Server Certbot: Not installed on this site (standard HTTPS)</p>",
    );
    for (const bad of ["Tier 1", "Tier 2", "Tier 3", "n/a", "K_sess suite: none"]) expect(html).not.toContain(bad);
  });

  it("green, amber and red Certbot cards keep full tier detail", () => {
    for (const [mode, lock, title] of [
      ["TWO_PARTY_PQC", "green", "Full Two-Party Post-Quantum Encryption"],
      ["IPFS_EXPIRED", "amber", "IPFS Anchor Expired — awaiting renewal"],
      ["FAIL_CLOSED", "red", "Fail-closed"],
    ]) {
      const html = pqcStatusLines(certbot(mode, lock, title));
      expect(html, lock).toContain("<p>Tier 1: ML-DSA-65 · Tier 2: 3/3</p>");
      expect(html, lock).toContain("<p>Tier 3: Enabled · bafyexample · epoch 3</p>");
      expect(html, lock).toContain("<p>Active K_sess suite: ML-KEM + ML-DSA-65 + K_sess AEAD · Sealed cookies: 7</p>");
      expect(html, lock).not.toContain("Browser Overlay:");
      expect(html, lock).not.toContain("Server Certbot:");
    }
  });

  it("renders the Security & Lock page with maroon wording and intact Certbot cards", async () => {
    const html = await render([maroon(), certbot("TWO_PARTY_PQC", "green", "Full Two-Party Post-Quantum Encryption")]);
    expect(html).toContain("PQC Security &amp; Lock");
    expect(html).toContain("Dynamic keyring fingerprint: <strong>b19cf59ccbfd626293766ae9d5b74adf</strong>");
    expect(html).toContain("www.nbcnews.com · MAROON");
    expect(html).toContain("Unidirectional browser-side overlay");
    expect(html).toContain("Browser Overlay: Active (TLS leaf-bound · Unidirectional PQC · 43 sealed cookies)");
    expect(html).toContain("Server Certbot: Not installed on this site (standard HTTPS)");
    expect(html).not.toContain("Tier 1: n/a · Tier 2: n/a");
    expect(html).toContain("certbot.example · GREEN");
    expect(html).toContain("<p>Tier 1: ML-DSA-65 · Tier 2: 3/3</p>");
    expect(html).toContain("<p>Tier 3: Enabled · bafyexample · epoch 3</p>");
  });
});
