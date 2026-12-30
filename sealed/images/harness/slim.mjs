import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync, rmSync, rmdirSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, extname, join, relative, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import acorn from 'internal/deps/acorn/acorn/dist/acorn'
import walker from 'internal/deps/acorn/acorn-walk/dist/walk'

const WHOLE = [/^@deepseek-ai\//, /^@earendil-works\/pi-ai$/, /^@img\//, /^@koromix\//, /^koffi$/, /^node-pty$/, /^sharp$/]
const ALSO = ['viem/accounts']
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
for (const name of ALSO) {
  const file = found(join(root, 'package.json'), 'import', name)
  if (!file) throw new Error(`${name} is not in the package`)
  take(file)
}
while (queue.length) {
  const file = queue.pop()
  for (const [how, name] of asksFor(file)) take(found(file, how, name))
}
const used = new Set([...keep].map(packageOf).filter(Boolean))
for (const file of all) {
  const pack = packageOf(file)
  if (used.has(pack) && dirname(file) === pack && PAPERS.test(relative(pack, file))) keep.add(file)
}

const dropped = all.filter((f) => !keep.has(f))
console.log(`slim: ${all.length} files, ${size(all)} MB; kept ${keep.size} files, ${size([...keep])} MB, ${used.size} of ${packageDirs.size} packages`)
for (const line of [...new Set(unknown)].sort()) console.log(`slim: not followed: ${line}`)
for (const file of dropped) rmSync(file)
const emptied = (dir) => {
  for (const e of readdirSync(dir, { withFileTypes: true })) if (e.isDirectory()) emptied(join(dir, e.name))
  if (dir !== modules && readdirSync(dir).length === 0) rmdirSync(dir)
}
emptied(modules)
