import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync, rmSync, rmdirSync, writeFileSync } from 'node:fs'
import { createRequire, isBuiltin } from 'node:module'
import { dirname, extname, join, relative, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import acorn from 'internal/deps/acorn/acorn/dist/acorn'
import walker from 'internal/deps/acorn/acorn-walk/dist/walk'

const WHOLE = [/^@deepseek-ai\//, /^@earendil-works\/pi-ai$/, /^@img\//, /^@koromix\//, /^koffi$/, /^node-pty$/, /^sharp$/]
const NEVER_ASKED = new Set(['@earendil-works/pi-ai/dist/api/bedrock-converse-stream.js'])
const PAPERS = /^(licen[cs]e|copying|notice|authors)/i
const CODE = new Set(['.js', '.mjs', '.cjs'])

const root = realpathSync(process.argv[2])
const modules = join(root, 'node_modules')

function* filesUnder(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const at = join(dir, e.name)
    if (e.isDirectory()) yield* filesUnder(at)
    else yield at
  }
}

const packageDirs = new Map()
function packageOf(file) {
  const parts = relative(root, file).split(sep)
  const at = parts.lastIndexOf('node_modules')
  if (at < 0) return null
  const end = parts[at + 1].startsWith('@') ? at + 3 : at + 2
  const dir = join(root, ...parts.slice(0, end))
  if (!packageDirs.has(dir)) packageDirs.set(dir, parts.slice(at + 1, end).join('/'))
  return dir
}

const types = new Map()
function isModulePackage(dir) {
  if (types.has(dir)) return types.get(dir)
  const own = join(dir, 'package.json')
  const is = existsSync(own)
    ? JSON.parse(readFileSync(own, 'utf8')).type === 'module'
    : dir !== root && dirname(dir) !== dir && isModulePackage(dirname(dir))
  types.set(dir, is)
  return is
}

function treeOf(file, text) {
  const options = { ecmaVersion: 'latest', allowHashBang: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true }
  const kinds = extname(file) === '.mjs' || (extname(file) === '.js' && isModulePackage(dirname(file))) ? ['module', 'script'] : ['script', 'module']
  let why
  for (const sourceType of kinds) {
    try { return acorn.parse(text, { ...options, sourceType }) } catch (err) { why ??= err }
  }
  throw new Error(`${relative(root, file)}: ${why.message}`)
}

const literal = (n) => (n && n.type === 'Literal' && typeof n.value === 'string' ? n.value : n && n.type === 'TemplateLiteral' && n.expressions.length === 0 ? n.quasis[0].value.cooked : null)
const isOwnUrl = (n) => n && n.type === 'MemberExpression' && n.property.name === 'url' && n.object.type === 'MetaProperty'

const unknown = []
const missing = new Set()
function asksFor(file) {
  const asked = []
  const text = readFileSync(file, 'utf8')
  walker.full(treeOf(file, text), (n) => {
    const open = (arg, how) => {
      const name = literal(arg)
      if (name !== null) asked.push([how, name])
      else if (arg) unknown.push(`${relative(root, file)}: ${text.slice(n.start, n.end).slice(0, 120).replace(/\s+/g, ' ')}`)
    }
    if (n.type === 'ImportDeclaration' || n.type === 'ExportAllDeclaration' || (n.type === 'ExportNamedDeclaration' && n.source)) asked.push(['import', n.source.value])
    else if (n.type === 'ImportExpression') open(n.source, 'import')
    else if (n.type === 'NewExpression' && n.callee.name === 'URL' && isOwnUrl(n.arguments[1])) { if (literal(n.arguments[0])) asked.push(['file', literal(n.arguments[0])]) }
    else if (n.type === 'CallExpression') {
      const f = n.callee
      const isRequire = f.type === 'Identifier' && /^_*(require|createLazyRequire)\d*$/i.test(f.name)
      const isRequireResolve = f.type === 'MemberExpression' && f.property.name === 'resolve' && f.object.type === 'Identifier' && /^_*require\d*$/i.test(f.object.name)
      const isImportResolve = f.type === 'MemberExpression' && f.property.name === 'resolve' && f.object.type === 'MetaProperty'
      if (isRequire || isRequireResolve) open(n.arguments[0], 'require')
      else if (isImportResolve) open(n.arguments[0], 'import')
    }
  })
  return asked
}

function found(file, how, name) {
  if (name.startsWith('node:') || name.startsWith('data:')) return null
  try {
    if (how === 'require') return createRequire(file).resolve(name)
    const url = how === 'file' ? new URL(name, pathToFileURL(file)).href : import.meta.resolve(name, pathToFileURL(file).href)
    return url.startsWith('file:') ? fileURLToPath(url) : null
  } catch { return null }
}

function matching(dir, target) {
  if (target === null) return []
  if (typeof target !== 'string') return Object.values(target).flatMap((t) => matching(dir, t))
  const [head, tail] = join(dir, target).split('*')
  const under = dirname(`${head}x`)
  return existsSync(under) ? [...filesUnder(under)].filter((f) => f.startsWith(head) && f.endsWith(tail)) : []
}

const all = [...filesUnder(root)]
const size = (files) => (files.reduce((sum, f) => sum + lstatSync(f).size, 0) / 1e6).toFixed(1)
const keep = new Set()
const queue = []
const take = (file) => {
  if (!file || keep.has(file) || !file.startsWith(root + sep)) return
  if (!existsSync(file) || !lstatSync(file).isFile()) return
  const pack = packageOf(file)
  if (pack && NEVER_ASKED.has(`${packageDirs.get(pack)}/${relative(pack, file).split(sep).join('/')}`)) return
  keep.add(file)
  if (CODE.has(extname(file))) queue.push(file)
  for (let dir = dirname(file); pack && dir.startsWith(pack); dir = dirname(dir)) {
    const own = join(dir, 'package.json')
    if (existsSync(own)) keep.add(own)
  }
}

for (const file of all) {
  const pack = packageOf(file)
  if (!pack || WHOLE.some((w) => w.test(packageDirs.get(pack)))) take(file)
}
const from = join(root, 'package.json')
const libraries = Object.keys(JSON.parse(readFileSync(from, 'utf8')).dependencies).filter((name) => !WHOLE.some((w) => w.test(name)))
const oneForm = (target) => (target?.import ? { ...target, require: target.import, default: target.import } : target)
for (const name of libraries) {
  const own = join(modules, name, 'package.json')
  const pack = JSON.parse(readFileSync(own, 'utf8'))
  if (!pack.exports || typeof pack.exports === 'string') throw new Error(`${name} lists no entries: keep it whole`)
  pack.exports = Object.fromEntries(Object.entries(pack.exports).map(([entry, target]) => [entry, oneForm(target)]))
  writeFileSync(own, `${JSON.stringify(pack, null, 2)}\n`)
}
for (const name of libraries) {
  const dir = join(modules, name)
  for (const [entry, target] of Object.entries(JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')).exports)) {
    const files = entry.includes('*') ? matching(dir, target) : ['import', 'require'].map((how) => found(from, how, name + entry.slice(1)))
    files.forEach(take)
  }
}
while (queue.length) {
  const file = queue.pop()
  for (const [how, name] of asksFor(file)) {
    const at = found(file, how, name)
    if (at) take(at)
    else if (!isBuiltin(name) && !name.startsWith('data:')) missing.add(`${relative(root, file)}: ${name}`)
  }
}
const used = new Set([...keep].map(packageOf).filter(Boolean))
for (const file of all) {
  const pack = packageOf(file)
  if (used.has(pack) && dirname(file) === pack && PAPERS.test(relative(pack, file))) keep.add(file)
}

const dropped = all.filter((f) => !keep.has(f))
console.log(`slim: ${all.length} files, ${size(all)} MB; kept ${keep.size} files, ${size([...keep])} MB, ${used.size} of ${packageDirs.size} packages`)
for (const line of [...new Set(unknown)].sort()) console.log(`slim: not followed: ${line}`)
for (const line of [...missing].sort()) console.log(`slim: not there: ${line}`)
for (const file of dropped) rmSync(file)
const emptied = (dir) => {
  for (const e of readdirSync(dir, { withFileTypes: true })) if (e.isDirectory()) emptied(join(dir, e.name))
  if (dir !== modules && readdirSync(dir).length === 0) rmdirSync(dir)
}
emptied(modules)
