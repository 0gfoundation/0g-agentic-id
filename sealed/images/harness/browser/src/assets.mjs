// The owner's page (ui/) and the noVNC client (vendor/), read from disk next to
// src/. build.mjs replaces this module with one that has them inlined, for a
// single-file build.
import { readFileSync } from 'node:fs'

const read = (rel) => { try { return readFileSync(new URL(rel, import.meta.url), 'utf8') } catch { return '' } }
export const ASSETS = {
  html: read('../ui/owner.html'),
  css: read('../ui/owner.css'),
  js: read('../ui/owner.js'),
  rfb: read('../vendor/novnc-rfb.js'),
}
