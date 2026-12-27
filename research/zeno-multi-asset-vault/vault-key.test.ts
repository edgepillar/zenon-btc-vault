import assert from "node:assert/strict"
import { mkdtemp, stat, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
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
