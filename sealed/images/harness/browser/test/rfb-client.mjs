// A small RFB client over the owner page's WebSocket, for tests: handshake,
// full-screen update requests (to see what the relay lets through), keys, clicks.
export function rfbOpen(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, ['binary']); ws.binaryType = 'arraybuffer'
    let b = Buffer.alloc(0); let stage = 'ver'; let W = 0, H = 0; let onUpdate = null
    const sendB = (x) => ws.send(x)
    ws.onerror = () => reject(new Error('ws error'))
    ws.onmessage = (e) => {
      b = Buffer.concat([b, Buffer.from(e.data)])
      for (;;) {
        if (stage === 'ver') { if (b.length < 12) return; b = b.subarray(12); sendB(Buffer.from('RFB 003.008\n')); stage = 'sec'; continue }
        if (stage === 'sec') { if (b.length < 1 || b.length < 1 + b[0]) return; b = b.subarray(1 + b[0]); sendB(Buffer.from([1])); stage = 'res'; continue }
        if (stage === 'res') { if (b.length < 4) return; b = b.subarray(4); sendB(Buffer.from([1])); stage = 'init'; continue }
        if (stage === 'init') {
          if (b.length < 24) return; const l = b.readUInt32BE(20); if (b.length < 24 + l) return
          W = b.readUInt16BE(0); H = b.readUInt16BE(2); b = b.subarray(24 + l)
          const pf = Buffer.alloc(20); pf[4] = 32; pf[5] = 24; pf[7] = 1; pf.writeUInt16BE(255, 8); pf.writeUInt16BE(255, 10); pf.writeUInt16BE(255, 12); pf[14] = 16; pf[15] = 8; sendB(pf)
          const enc = Buffer.alloc(8); enc[0] = 2; enc.writeUInt16BE(1, 2); enc.writeInt32BE(0, 4); sendB(enc) // Raw only
          stage = 'msg'
          resolve(api); continue
        }
        if (stage === 'msg') {
          if (b.length < 1) return
          if (b[0] === 0) { if (b.length < 4) return; upd = { left: b.readUInt16BE(2), rects: 0, outside: 0, bbox: null }; b = b.subarray(4); stage = 'rect'; continue }
          if (b[0] === 2) { b = b.subarray(1); continue } // Bell
          b = Buffer.alloc(0); return // anything else: ignore the rest
        }
        if (stage === 'rect') {
          if (upd.left === 0) { stage = 'msg'; onUpdate?.(upd); continue }
          if (b.length < 12) return
          const x = b.readUInt16BE(0), y = b.readUInt16BE(2), rw = b.readUInt16BE(4), rh = b.readUInt16BE(6), enc = b.readInt32BE(8)
          const need = enc === 0 ? 12 + rw * rh * 4 : 12
          if (b.length < need) return
          b = b.subarray(need); upd.left--
          if (enc === 0 && rw && rh) {
            upd.rects++
            const r = api.region
            if (x < r.x || y < r.y || x + rw > r.x + r.w || y + rh > r.y + r.h) upd.outside++
            const bb = upd.bbox || { x0: x, y0: y, x1: x + rw, y1: y + rh }
            upd.bbox = { x0: Math.min(bb.x0, x), y0: Math.min(bb.y0, y), x1: Math.max(bb.x1, x + rw), y1: Math.max(bb.y1, y + rh) }
          }
          continue
        }
        return
      }
    }
    let upd = null
    const api = {
      region: null,
      fullUpdate() {
        return new Promise(async (res) => {
          api.region = (await (await fetch(url.replace(/^ws/, 'http').replace('/ws?', '/state?'))).json()).region
          onUpdate = (u) => { onUpdate = null; res(u) }
          const rq = Buffer.alloc(10); rq[0] = 3; rq[1] = 0; rq.writeUInt16BE(W, 6); rq.writeUInt16BE(H, 8); sendB(rq) // ask for the whole screen
          setTimeout(() => res({ rects: -1, outside: -1, bbox: null }), 15000)
        })
      },
      key(sym) { for (const down of [1, 0]) { const k = Buffer.alloc(8); k[0] = 4; k[1] = down; k.writeUInt32BE(sym, 4); sendB(k) } },
      click(x, y) { for (const mask of [0, 1, 0]) { const m = Buffer.alloc(6); m[0] = 5; m[1] = mask; m.writeUInt16BE(x, 2); m.writeUInt16BE(y, 4); sendB(m) } },
    }
  })
}
