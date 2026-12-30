import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const from = join(process.argv[2], 'package.json')
const require = createRequire(from)
const read = (file) => JSON.parse(readFileSync(file, 'utf8'))
const libraries = Object.keys(read(from).dependencies).filter((name) => !name.startsWith('@deepseek-ai/'))
const entries = libraries.flatMap((name) => Object.keys(read(join(process.argv[2], 'node_modules', name, 'package.json')).exports)
  .filter((entry) => !entry.includes('*') && !entry.endsWith('.json')).map((entry) => name + entry.slice(1)))

const broken = []
for (const entry of entries) {
  try {
    const names = (m) => Object.keys(m).filter((n) => n !== 'module.exports' && n !== '__esModule').sort().join()
    const imported = names(await import(import.meta.resolve(entry, pathToFileURL(from).href)))
    if (names(require(entry)) !== imported) broken.push(`${entry}: require gives other names than import`)
  } catch (err) { broken.push(`${entry}: ${err.message}`) }
}
if (broken.length || !entries.length) {
  console.error(`of ${entries.length} public entries of ${libraries.join(', ')} these do not load:\n${broken.join('\n')}`)
  process.exit(1)
}
console.log(`all ${entries.length} public entries of ${libraries.join(', ')} load, by import and by require`)
