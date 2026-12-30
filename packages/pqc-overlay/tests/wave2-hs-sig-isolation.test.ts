import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { afterAll, describe, expect, it } from "vitest";
import { startCookieProxy, startWrappedOrigin } from "../src/index.js";

function selfSignedCert(): { key: string; cert: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-w2-cert-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-keyout", keyPath, "-out", certPath, "-days", "2", "-nodes",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,IP:127.0.0.2,DNS:localhost",
  ], { stdio: "ignore" });
  const key = fs.readFileSync(keyPath, "utf8");
  const cert = fs.readFileSync(certPath, "utf8");
  fs.rmSync(dir, { recursive: true, force: true });
  return { key, cert };
}

type Mode = "ok" | "missing" | "bad" | "stripped" | "malformed";

/** Front proxy that rewrites discovery and handshake JSON replies per the attack mode. */
async function startTamperFront(targetPort: number, bindHost: string, key: string, cert: string, mode: () => Mode) {
  const handler = (client: tls.TLSSocket): void => {
    const upstream = tls.connect({ host: "127.0.0.1", port: targetPort, rejectUnauthorized: false });
    client.on("data", (d) => upstream.write(d));
    let buf = Buffer.alloc(0);
    upstream.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      for (;;) {
        const split = buf.indexOf("\r\n\r\n");
        if (split < 0) return;
        const header = buf.subarray(0, split).toString("latin1");
        const m = /content-length:\s*(\d+)/i.exec(header);
        const len = m ? Number(m[1]) : 0;
        if (buf.length < split + 4 + len) return;
        let body = buf.subarray(split + 4, split + 4 + len);
        buf = buf.subarray(split + 4 + len);
        const current = mode();
        if (/content-type:\s*application\/json/i.test(header) && current !== "ok") {
          try {
            const json = JSON.parse(body.toString("utf8")) as Record<string, unknown>;
            const isDiscovery = typeof json.handshake_path === "string";
            const isHandshake = !isDiscovery && ("sid" in json || "server_hs_sig" in json || "directional_nonces" in json || json.ok === true);
            if (isDiscovery && current === "missing") {
              json.handshake_capabilities = { directional_nonces: true, x25519_ephemeral: true, server_hs_sig: true };
              body = Buffer.from(JSON.stringify(json));
            } else if (isHandshake && current === "missing") {
              delete json.server_hs_sig;
              body = Buffer.from(JSON.stringify(json));
            } else if (isHandshake && current === "bad") {
              const sig = Buffer.from(String(json.server_hs_sig ?? ""), "base64");
              if (sig.length) sig[10] = sig[10]! ^ 0xff;
              json.server_hs_sig = sig.toString("base64");
              body = Buffer.from(JSON.stringify(json));
            } else if (isHandshake && current === "stripped") {
              delete json.server_hs_sig;
              body = Buffer.from(JSON.stringify(json));
            } else if (isHandshake && current === "malformed") {
              body = Buffer.from("{not json", "utf8");
            }
          } catch {
            /* leave unchanged */
          }
        }
        const newHeader = header.replace(/content-length:\s*\d+/i, "Content-Length: " + body.length);
        client.write(Buffer.concat([Buffer.from(newHeader + "\r\n\r\n", "latin1"), body]));
      }
    });
    const close = () => {
      client.destroy();
      upstream.destroy();
    };
    client.on("error", close);
    upstream.on("error", close);
    client.on("close", close);
    upstream.on("close", close);
  };
  const server = tls.createServer({ key, cert }, handler);
  void bindHost;
  // Bind the front on BOTH loopback stacks. The proxy reaches it as "localhost", which resolves to ::1
  // or 127.0.0.1 depending on the OS / dns-result-order; a single-stack listener made the valid-signature
  // case fail (CONNECT 502 / empty body) whenever "localhost" resolved to the other family.
  await new Promise<void>((resolve) => server.listen({ port: 0, host: "127.0.0.1" }, resolve));
  const port = (server.address() as net.AddressInfo).port;
  const server6 = tls.createServer({ key, cert }, handler);
  const v6Bound = await new Promise<boolean>((resolve) => {
    server6.once("error", () => resolve(false));
    server6.listen({ port, host: "::1", ipv6Only: true }, () => resolve(true));
  });
  return {
    port,
    close: async () => {
      await new Promise<void>((r) => server.close(() => r()));
      if (v6Bound) await new Promise<void>((r) => server6.close(() => r()));
    },
  };
}

function connectThroughProxy(proxyPort: number, host: string, originPort: number, ca: string): Promise<{ connectStatus: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: host + ":" + originPort });
    req.on("connect", (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        resolve({ connectStatus: res.statusCode ?? 0, body: "" });
        return;
      }
      const secure = tls.connect({ socket, ca, servername: host, rejectUnauthorized: true }, () => {
        secure.write("GET /hello HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
      });
      const chunks: Buffer[] = [];
      secure.on("data", (c) => chunks.push(c));
      secure.on("end", () => resolve({ connectStatus: 200, body: Buffer.concat(chunks).toString("utf8") }));
      secure.on("error", (err) => {
        console.error(`[DIAG client] browser TLS error host=${host}: ${(err as Error).message}`);
        resolve({ connectStatus: 200, body: "CLIENT_TLS_ERROR " + (err as Error).message });
      });
    });
    req.on("error", (err) => {
      console.error(`[DIAG client] CONNECT request error host=${host}: ${err.message}`);
      resolve({ connectStatus: -1, body: "CONNECT_REQUEST_ERROR " + err.message });
    });
    req.end();
  });
}

const cleanups: Array<() => unknown> = [];
afterAll(async () => {
  for (const c of cleanups) await c();
});

async function scenario(mode: Mode) {
  const pem = selfSignedCert();
  // Host A: wrapped origin that signs server_hs_sig, behind a tampering front on 127.0.0.2.
  const originA = await startWrappedOrigin({ keyPem: pem.key, certPem: pem.cert, serverHsSig: mode !== "missing" });
  let current: Mode = "ok";
  const front = await startTamperFront(originA.port, "localhost", pem.key, pem.cert, () => current);
  // Host B: healthy wrapped origin on 127.0.0.1.
  const originB = await startWrappedOrigin({ keyPem: pem.key, certPem: pem.cert, serverHsSig: true });
  const proxy = await startCookieProxy({ rejectUnauthorized: false });
  cleanups.push(() => proxy.close(), () => front.close(), () => originA.close(), () => originB.close());

  const healthyBefore = await connectThroughProxy(proxy.port, "127.0.0.1", originB.port, proxy.caCertPem);
  expect(healthyBefore.body).toContain("wrapped-ok");
  expect(proxy.status().find((s) => s.host === "127.0.0.1")?.mode).toBe("TWO_PARTY_PQC");

  current = mode;
  const attacked = await connectThroughProxy(proxy.port, "localhost", front.port, proxy.caCertPem);
  const modeA = proxy.status().find((s) => s.host === "localhost")?.mode;

  const healthyAfter = await connectThroughProxy(proxy.port, "127.0.0.1", originB.port, proxy.caCertPem);
  const modeB = proxy.status().find((s) => s.host === "127.0.0.1")?.mode;
  return { attacked, modeA, healthyAfter, modeB };
}

describe("Wave 2: per-host fail-closed server_hs_sig parity (no Christmas-light cascading)", () => {
  it("accepts a valid server_hs_sig", async () => {
    const r = await scenario("ok");
    if (!r.attacked.body.includes("wrapped-ok")) {
      console.error("[DIAG test] attacked=" + JSON.stringify(r.attacked) + " modeA=" + r.modeA + " healthyAfter=" + JSON.stringify(r.healthyAfter) + " modeB=" + r.modeB);
    }
    expect(r.attacked.body).toContain("wrapped-ok");
    expect(r.modeA).toBe("TWO_PARTY_PQC");
  }, 120000);

  for (const mode of ["missing", "bad", "stripped", "malformed"] as Mode[]) {
    const label = {
      missing: "missing server_hs_sig when discovery does not advertise it but... (capability advertised, signature omitted)",
      bad: "bad server_hs_sig",
      stripped: "stripped server_hs_sig when capability advertised",
      malformed: "malformed 200 handshake reply",
    }[mode as "missing" | "bad" | "stripped" | "malformed"];
    it("fails closed for that host only on " + label, async () => {
      const r = await scenario(mode);
      expect(r.attacked.connectStatus).toBe(502);
      expect(r.attacked.body).not.toContain("wrapped-ok");
      expect(r.modeA).toBe("FAIL_CLOSED");
      expect(r.healthyAfter.connectStatus).toBe(200);
      expect(r.healthyAfter.body).toContain("wrapped-ok");
      expect(r.modeB).toBe("TWO_PARTY_PQC");
    }, 120000);
  }
});

void https;
