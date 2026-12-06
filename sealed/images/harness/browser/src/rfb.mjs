// The owner's VNC stream: WebSocket framing for the relay to Xvnc, and the
// filter that holds a box-only hand-off to its box. Pure; unit-tested.
import { createHash } from 'node:crypto'

export const wsAccept = (key) => createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')

export function wsFrame(payload, op = 0x2) {
  const len = payload.length; let h
  if (len < 126) h = Buffer.from([0x80 | op, len])
  else if (len < 65536) { h = Buffer.alloc(4); h[0] = 0x80 | op; h[1] = 126; h.writeUInt16BE(len, 2) }
  else { h = Buffer.alloc(10); h[0] = 0x80 | op; h[1] = 127; h.writeBigUInt64BE(BigInt(len), 2) }
  return Buffer.concat([h, payload])
}

// Splits a client's (masked) WebSocket stream into frames: feed(bytes) calls
// onFrame(op, payload). A frame over max bytes is not buffered: it ends the
// stream (onFrame gets a close, 0x8).
export function wsReader(onFrame, max = 1 << 20) {
  let buf = Buffer.alloc(0)
  return (d) => {
    buf = Buffer.concat([buf, d])
    for (;;) {
      if (buf.length < 2) return
      let len = buf[1] & 0x7f; let off = 2
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4 } else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10 }
      if (len > max) { buf = Buffer.alloc(0); onFrame(0x8, Buffer.alloc(0)); return }
      const masked = buf[1] & 0x80; const mOff = off; if (masked) off += 4
      if (buf.length < off + len) return
      const payload = Buffer.from(buf.subarray(off, off + len))
      if (masked) { const m = buf.subarray(mOff, mOff + 4); for (let i = 0; i < payload.length; i++) payload[i] ^= m[i & 3] }
      const op = buf[0] & 0x0f; buf = buf.subarray(off + len)
      if (onFrame(op, payload) === false) return
    }
  }
}

// Client-to-server RFB 3.8, read message by message while a box-only hand-off
// is on: the pointer is clamped into the box and keeps only its left button
// (the right one opens Chromium's context menu, which acts on the whole tab;
// the middle one pastes or opens links), update requests are cut to the box (so no pixels outside it are
// ever sent), keys / clipboard / resizes are dropped, and anything this does
// not know ends the stream. Only RFB 3.8 with no security, and no extended
// mouse buttons (taken out of the encodings the client offers), so that its
// message boundaries are the server's. The extended clipboard is taken out
// too: offered, TigerVNC sends its clipboard capabilities and noVNC answers
// them at once with a ClientCutText. box() gives the current box in screen px
// with a version that changes when the box moves; push() returns false to close.
const EXTENDED_MOUSE_BUTTONS = -316
const EXTENDED_CLIPBOARD = -1063131698 // 0xC0A1E5CE
const CUT_MAX = 1 << 20 // a ClientCutText longer than this ends the stream rather than being buffered
// A SetEncodings message without some (pseudo-)encodings.
function withoutEncodings(m, drop) {
  const list = []
  for (let i = 4; i + 4 <= m.length; i += 4) { const e = m.readInt32BE(i); if (!drop.includes(e)) list.push(e) }
  const b = Buffer.alloc(4 + 4 * list.length); b[0] = 2; b.writeUInt16BE(list.length, 2)
  list.forEach((e, i) => b.writeInt32BE(e, 4 + 4 * i))
  return b
}

// onInput() is called for each pointer or key event the owner sends (the owner is there).
export function rfbFilter(box, write, onInput = () => {}) {
  let buf = Buffer.alloc(0); let stage = 0; let version = -1; let cu = false
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v))
  const rect = (b, at) => { const r = box().rect; b.writeUInt16BE(r.x, at); b.writeUInt16BE(r.y, at + 2); b.writeUInt16BE(r.w, at + 4); b.writeUInt16BE(r.h, at + 6); return b }
  const request = (incremental) => { const b = Buffer.alloc(10); b[0] = 3; b[1] = incremental ? 1 : 0; return rect(b, 2) }
  const continuous = () => { const b = Buffer.alloc(10); b[0] = 150; b[1] = 1; return rect(b, 2) }
  // When the box moves (a puzzle opens), ask for the new area in full.
  const sync = () => { if (stage === 3 && version !== box().version) { version = box().version; write(request(false)); if (cu) write(continuous()) } }
  return {
    sync,
    push(d) {
      buf = Buffer.concat([buf, d])
      for (;;) {
        if (stage < 3) { // ProtocolVersion (12), security type (1: None), ClientInit (1)
          const need = stage === 0 ? 12 : 1
          if (buf.length < need) return true
          if (stage === 0 && buf.subarray(0, 12).toString('latin1') !== 'RFB 003.008\n') return false
          if (stage === 1 && buf[0] !== 1) return false
          write(buf.subarray(0, need)); buf = buf.subarray(need); stage++
          if (stage === 3) version = box().version
          continue
        }
        if (!buf.length) return true
        const t = buf[0]; let len
        switch (t) {
          case 0: len = 20; break // SetPixelFormat
          case 2: if (buf.length < 4) return true; len = 4 + 4 * buf.readUInt16BE(2); break // SetEncodings
          case 3: case 150: len = 10; break // FramebufferUpdateRequest, EnableContinuousUpdates
          case 4: len = 8; break // KeyEvent
          case 5: len = 6; break // PointerEvent (extended buttons are never on)
          case 6: if (buf.length < 8) return true; if (Math.abs(buf.readInt32BE(4)) > CUT_MAX) return false; len = 8 + Math.abs(buf.readInt32BE(4)); break // ClientCutText (a negative length: extended), dropped
          case 248: if (buf.length < 9) return true; len = 9 + buf[8]; break // ClientFence
          case 250: len = 4; break // XVP
          case 251: if (buf.length < 8) return true; len = 8 + 16 * buf[6]; break // SetDesktopSize
          case 255: if (buf.length < 2) return true; if (buf[1] !== 0) return false; len = 12; break // QEMU extended key
          default: return false
        }
        if (buf.length < len) return true
        const m = Buffer.from(buf.subarray(0, len)); buf = buf.subarray(len)
        if (t === 4 || t === 5) onInput()
        if (t === 5) {
          const r = box().rect
          m[1] &= 0x01 // the left button alone
          m.writeUInt16BE(clamp(m.readUInt16BE(2), r.x, r.x + r.w - 1), 2); m.writeUInt16BE(clamp(m.readUInt16BE(4), r.y, r.y + r.h - 1), 4)
          write(m)
        } else if (t === 3) { sync(); write(request(m[1] === 1)) }
        else if (t === 150) { cu = m[1] === 1; write(cu ? continuous() : m) }
        else if (t === 2) write(withoutEncodings(m, [EXTENDED_MOUSE_BUTTONS, EXTENDED_CLIPBOARD]))
        else if (t === 0 || t === 248) write(m)
        // 4 KeyEvent, 6 ClientCutText, 250 XVP, 251 SetDesktopSize, 255 QEMU key: dropped
      }
    },
  }
}
