import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { mkdtemp, readdir, stat, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { loadKey } from "./spv-client.js"
import { makeKey } from "./vault-key.js"

test("makes a key file that the programs open, each time for another account", async () => {
  const dir = await mkdtemp(join(tmpdir(), "vault-key-"))
  const [file, passwordFile] = [join(dir, "key.json"), join(dir, "password")]
  await writeFile(passwordFile, "correct horse\n", { mode: 0o600 })
  const address = await makeKey(file, "correct horse\n")
  assert.match(address, /^z1[0-9a-z]{38}$/)
  assert.equal((await stat(file)).mode & 0o777, 0o600)
  assert.equal((await loadKey({ file, passwordFile, index: 0, address })).address.toString(), address)
  assert.notEqual(await makeKey(join(dir, "other.json"), "correct horse"), address)
  await assert.rejects(makeKey(file, "correct horse"), /EEXIST/)
  await assert.rejects(makeKey(join(dir, "empty.json"), "\n"), /password on standard input is empty/)
})

test("leaves no half of a key file on a full disk", async () => {
  const dir = await mkdtemp(join(tmpdir(), "vault-key-"))
  // A shell's limit stands in for the disk: no file takes a byte.
  const make = (limit: string) => spawnSync("sh", ["-c", `ulimit -f ${limit}; exec "$@"`, "sh", process.execPath, "--import", "tsx",
    fileURLToPath(new URL("./vault-key.ts", import.meta.url)), join(dir, "key.json")], { input: "correct horse\n", encoding: "utf8" })
  const full = make("0")
  assert.equal(full.status, 1)
  assert.match(full.stdout, /^VAULT_KEY_FAILED EFBIG/)
  assert.deepEqual(await readdir(dir), [])
  const made = make("unlimited")
  assert.equal(made.status, 0)
  assert.match(made.stdout, /^VAULT_KEY \{"address":"z1/)
})
