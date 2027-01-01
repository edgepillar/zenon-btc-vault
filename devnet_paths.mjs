// Which lines of the vault's programs no process of a devnet run has run. Takes the directories with what V8 has counted.
import { readdirSync, readFileSync } from "node:fs"
import { SourceMap } from "node:module"
import { join, basename } from "node:path"

const files = new Map()
let processes = 0
for (const directory of process.argv.slice(2)) {
  let names
  try { names = readdirSync(directory).filter((name) => name.startsWith("coverage-")) } catch (error) { console.log(String(error)); continue }
  for (const name of names) {
    let report
    try { report = JSON.parse(readFileSync(join(directory, name), "utf8")) } catch (error) { console.log(name, String(error)); continue }
    processes += 1
    const maps = report["source-map-cache"] ?? {}
    for (const { url, functions } of report.result) {
      const short = basename(url.split("?")[0])
      if (!/\/flows\//.test(url) || !/^(light|spv|vault)-.*\.ts$/.test(short)) continue
      const kept = Object.entries(maps).find(([key]) => key.split("?")[0] === url.split("?")[0])?.[1]
      if (kept?.data == null || !kept.lineLengths) { console.log("no map for", short); continue }
      const map = new SourceMap(kept.data)
      const file = files.get(short) ?? { ran: new Set(), code: new Set(), processes: 0 }
      files.set(short, file)
      file.processes += 1
      const starts = [0]
      for (const length of kept.lineLengths) starts.push(starts.at(-1) + length + 1)
      const size = starts.at(-1)
      // The innermost range counts, and V8 lists the outer ones first.
      const counts = new Int32Array(size + 1).fill(-1)
      const ranges = functions.flatMap(({ ranges }) => ranges).sort((a, b) => (b.endOffset - b.startOffset) - (a.endOffset - a.startOffset))
      for (const { startOffset, endOffset, count } of ranges) counts.fill(count, startOffset, Math.min(endOffset, size))
      for (let line = 0; line < kept.lineLengths.length; line += 1) {
        for (let column = 0; column < kept.lineLengths[line]; column += 3) {
          const entry = map.findEntry(line, column)
          if (entry?.originalLine === undefined || entry.generatedLine !== line) continue
          file.code.add(entry.originalLine + 1)
          if (counts[starts[line] + column] > 0) file.ran.add(entry.originalLine + 1)
        }
      }
    }
  }
}
console.log(`PATHS of ${processes} processes`)
for (const [name, { ran, code, processes: times }] of [...files].sort()) {
  const missed = [...code].filter((line) => !ran.has(line)).sort((a, b) => a - b)
  const spans = []
  for (const line of missed) (spans.at(-1)?.[1] === line - 1 ? spans.at(-1)[1] = line : spans.push([line, line]))
  console.log(`PATHS ${name}: ${times} processes, ${ran.size} of ${code.size} lines; not ${spans.map(([a, b]) => a === b ? a : `${a}-${b}`).join(" ")}`)
}
