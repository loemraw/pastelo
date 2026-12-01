import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { encrypt, decrypt } from "../web/crypto.js";

const PASTELO = fileURLToPath(new URL("../pastelo.py", import.meta.url));

// Resolves once the server prints the port it listens on.
function startPastelo(dataDir) {
  const server = spawn("python3", [PASTELO, "--data", dataDir, "--port", "0"], {
    stdio: ["ignore", "ignore", "pipe"],
  });
  return new Promise((resolve, reject) => {
    let stderr = "";
    server.stderr.setEncoding("utf8");
    server.stderr.on("data", (chunk) => {
      stderr += chunk;
      const match = stderr.match(/pastelo listening on http:\/\/[^\s:]+:(\d+)/);
      if (match) {
        resolve({ server, port: Number(match[1]) });
      }
    });
    server.on("exit", (code) => reject(new Error(`pastelo exited with ${code}:\n${stderr}`)));
  });
}

function stopPastelo(server) {
  return new Promise((resolve) => {
    server.once("exit", (code) => resolve(code));
    server.kill("SIGTERM");
  });
}

test("a paste goes to pastelo encrypted and comes back decryptable, directly and through a short link", async () => {
  const dataDir = await mkdtemp(join(tmpdir(), "pastelo-flow-"));
  const { server, port } = await startPastelo(dataDir);
  const origin = `http://127.0.0.1:${port}`;

  try {
    const text = "The quick brown fox jumps over the lazy dog.\nSecond line: 🦊";
    const { key, iv, ciphertext } = await encrypt(text);

    const created = await fetch(`${origin}/api/pastes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ iv, ciphertext }),
    });
    assert.equal(created.status, 201);
    const { id } = await created.json();

    const fetched = await fetch(`${origin}/p/${id}/data`);
    assert.equal(fetched.status, 200);
    const data = await fetched.json();
    assert.deepEqual(data, { iv, ciphertext });
    assert.equal(await decrypt(key, data.iv, data.ciphertext), text);

    const stored = await readFile(join(dataDir, `${id}.json`), "utf8");
    assert.ok(!stored.includes("quick brown fox"), "the stored file holds the plaintext");
    assert.ok(!stored.includes(key), "the stored file holds the key");

    const shortened = await fetch(`${origin}/api/short-links`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, key }),
    });
    assert.equal(shortened.status, 201);
    const { code } = await shortened.json();
    assert.match(code, /^[23456789abcdefghjkmnpqrstuvwxyz]{6}$/);

    const redirect = await fetch(`${origin}/p/${code}`, { redirect: "manual" });
    assert.equal(redirect.status, 302);
    const target = redirect.headers.get("location").match(/^\/p\/([A-Za-z0-9_-]{22})#([A-Za-z0-9_-]{43})$/);
    assert.ok(target, `unexpected Location: ${redirect.headers.get("location")}`);
    const [, targetId, targetKey] = target;
    assert.equal(targetId, id);
    const targetData = await (await fetch(`${origin}/p/${targetId}/data`)).json();
    assert.equal(await decrypt(targetKey, targetData.iv, targetData.ciphertext), text);
    assert.deepEqual(await readdir(dataDir), [`${id}.json`], "the short link was written to disk");

    assert.equal(await stopPastelo(server), 0, "pastelo didn't exit cleanly on SIGTERM");
  } finally {
    server.kill("SIGKILL");
    await rm(dataDir, { recursive: true, force: true });
  }
});
