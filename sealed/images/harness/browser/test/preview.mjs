// The owner's page with a scripted server and a fake VNC screen, to look at in
// a real browser:  node test/preview.mjs [port] [screen.png] [card.json]
//   /api/browser-live?t=cycle   standby 4 s -> a Turnstile check 10 s -> passed -> standby
//   /api/browser-live?t=hc      standby 2 s -> a large box (image puzzle size)
//   /api/browser-live?t=full    standby 3 s -> the whole browser
//   /api/browser-live?t=idle    standby, with a last hand-off
//   /api/browser-live?t=gone    an expired link
//   add &lang=zh for Chinese; &anon for an agent without a readable AgentDNA card
import http from 'node:http'
import { readFileSync } from 'node:fs'
import { ASSETS } from '../src/assets.mjs'

const [port = 8766, screenPng, cardJson] = process.argv.slice(2)
const card = cardJson ? JSON.parse(readFileSync(cardJson, 'utf8')) : null
const AGENT = card ? { id: String(card.registrations?.[0]?.agentId || ''), name: card.name, seal: card.registrations?.[0]?.agentAddress || '', image: card.image, tee: true, chainId: card.registrations?.[0]?.chainId } : {}
const MOCK_RFB = `window.RFB=class extends EventTarget{constructor(target,url){super();
const d=document.createElement('div');d.style.cssText='display:flex;width:100%;height:100%;overflow:auto;background:rgb(40,40,40)';
const c=document.createElement('canvas');c.width=1280;c.height=800;c.style.cssText='margin:auto;width:1280px;height:800px';d.appendChild(c);target.appendChild(d);this._c=c
setTimeout(()=>this.dispatchEvent(new CustomEvent('connect')),300);const img=new Image();img.onload=()=>setTimeout(()=>c.getContext('2d').drawImage(img,0,0),700);img.src='/screen.png'}
set scaleViewport(v){if(v){this._c.style.width='100%';this._c.style.height='100%';this._c.style.objectFit='contain'}}get scaleViewport(){return false}
disconnect(){}focus(){}sendKey(k,c,d){(window.__keys=window.__keys||[]).push(d===undefined?k:[k,d])}}`
const TS = { x: 184, y: 383, w: 316, h: 81 }; const HC = { x: 300, y: 90, w: 536, h: 586 }
const t0 = {}
function state(scene) {
  const el = Date.now() - (t0[scene] || Date.now())
  const idle = (last) => ({ phase: 'idle', id: null, last, linkExpiresIn: 40000, vnc: true })
  const check = (id, region, provider, host) => ({ phase: 'check', id, host, provider, region, expiresIn: 1180, last: null, vnc: true })
  if (scene === 'cycle') return el < 4000 ? idle(null) : el < 14000 ? check(1, TS, 'Cloudflare', 'console.neon.tech') : idle({ id: 1, mode: 'check', host: 'console.neon.tech', provider: 'Cloudflare', outcome: 'passed', at: t0[scene] + 14000 })
  if (scene === 'hc') return el < 2000 ? idle(null) : check(2, HC, 'hCaptcha', 'supabase.com')
  if (scene === 'full') return el < 3000 ? idle(null) : { phase: 'full', id: 3, host: 'www.geetest.com', reason: 'Start and solve the GeeTest demo check, then press Done.', region: null, expiresIn: 1150, last: null, vnc: true }
  return idle({ id: 9, mode: 'check', host: 'supabase.com', provider: 'hCaptcha', outcome: 'passed', at: Date.now() - 180000 })
}
http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x'); const scene = u.searchParams.get('t') || 'cycle'
  if (u.pathname === '/screen.png') { res.writeHead(200, { 'content-type': 'image/png' }); return res.end(screenPng ? readFileSync(screenPng) : '') }
  if (scene === 'gone' && u.pathname !== '/api/browser-live') { res.writeHead(403); return res.end('expired') }
  if (u.pathname === '/api/browser-live') {
    t0[scene] = Date.now()
    const cfg = JSON.stringify({ agent: u.searchParams.has('anon') ? {} : AGENT, vnc: true }).replace(/</g, '\\u003c')
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    return res.end(ASSETS.html.replace('{{CSS}}', () => ASSETS.css).replace('{{CONFIG}}', () => cfg).replace('{{JS}}', () => ASSETS.js).replace('{{RFB}}', () => MOCK_RFB))
  }
  if (u.pathname === '/api/browser-live/state') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify(state(scene))) }
  if (u.pathname === '/api/browser-live/input') { let b = ''; req.on('data', (d) => { b += d }); req.on('end', () => { if (!/"here"/.test(b)) console.log('input', b); res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}') }); return }
  res.writeHead(404); res.end()
}).listen(Number(port), '127.0.0.1', () => console.log(`preview on http://127.0.0.1:${port}/api/browser-live?t=cycle`))
