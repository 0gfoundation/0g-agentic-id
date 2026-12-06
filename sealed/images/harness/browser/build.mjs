// Builds dist/browser-live.mjs: src/ in one file, with the owner's page and the
// noVNC client inlined (assets.mjs replaced). For dev deploys as an owner
// upload; the image runs src/main.mjs as it is.
//   ESBUILD=<path to esbuild's lib/main.js> node build.mjs [outfile]
import { readFileSync } from 'node:fs'
const { build } = await import(process.env.ESBUILD || 'esbuild')
const here = new URL('.', import.meta.url).pathname
const read = (p) => readFileSync(here + p, 'utf8')
const inline = {
  name: 'inline-assets',
  setup(b) {
    b.onLoad({ filter: /[\\/]src[\\/]assets\.mjs$/ }, () => ({
      contents: `export const ASSETS = ${JSON.stringify({ html: read('ui/owner.html'), css: read('ui/owner.css'), js: read('ui/owner.js'), rfb: read('vendor/novnc-rfb.js') })}`,
      loader: 'js',
    }))
  },
}
const outfile = process.argv[2] || here + 'dist/browser-live.mjs'
await build({ entryPoints: [here + 'src/main.mjs'], bundle: true, platform: 'node', format: 'esm', target: 'node20', outfile, plugins: [inline], logLevel: 'warning', legalComments: 'none' })
console.log('built', outfile)
