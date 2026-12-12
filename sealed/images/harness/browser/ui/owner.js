// The owner's page for an agent's browser: one link to keep open (standby).
// When the agent meets a human check, its box shows up here at once, with a
// sound and a notification if the owner turned them on; when the agent hands
// over the whole browser, the browser shows here; then back to standby.
// The server fills #cfg ({ agent, vnc }) and inlines noVNC's RFB client before
// this module (live view); without VNC the page polls screenshots instead.
const cfg = JSON.parse(document.getElementById('cfg').textContent)
const params = new URLSearchParams(location.search)
const lang = /^zh/i.test(params.get('lang') || navigator.language || '') ? 'zh' : 'en'
const STR = {
  en: {
    doc: 'Agent standby', you: 'Your agent', standbyEye: 'Standing by', checkEye: 'Needs you', fullEye: 'Handed to you',
    live: 'Live', liveOff: 'Reconnecting…', liveGone: 'Expired',
    crumb: '#{id}', agentNo: 'Agent #{id}', tee: 'TEE-attested',
    alertsBtn: 'Turn on sound & notifications', alertsOn: 'Alerts on', lastline: 'Last: {what} · {outcome} · {ago}', ago: { s: 'just now', m: '{n} min ago', h: '{n} h ago' },
    whatCheck: '{provider} check on {host}', whatFull: 'whole browser on {host}',
    outcomeWord: { passed: 'passed', answered: 'answered', cleared: 'went away', declined: 'skipped', expired: 'expired', away: 'nobody there', done: 'handed back' },
    label: 'Only this box is shared', doneBtn: 'Done · hand back', kbhint: 'Click into the page and type: any language, paste works too', kblabel: 'Type into the agent’s browser',
    notnow: 'Not now', reload: 'Reconnect', wait: 'I’ll wait {m} more min', waitSoon: 'Under a minute left',
    note: { idle: 'This link stops working after 12 hours unused. Keep it to yourself.', check: 'Keys and clipboard are never sent. I take over again the moment it passes.', full: 'What you do here happens in my browser. Press Done to hand it back.' },
    notify: { check: '{provider} check on {host}', full: 'Take over the browser: {reason}', title: '{name} needs you' },
    pokes: ['Not me — the box below! 👇', 'Still here, waiting for you :)', 'Agent #{id} reporting for duty!'],
    idle: { title: 'All quiet for now', body: 'Keep this page open. When I hit a human check, it shows up right here.' },
    connecting: { title: 'Hang on, opening my browser', body: 'Connecting you to it now.', status: 'Connecting…' },
    check: { title: 'I’m stuck on {host}', body: 'It wants to know a person is here, and I’m not allowed to answer that myself. Could you do this one for me?', status: 'You’re in · answer inside the box' },
    full: { title: '{reason}', body: 'Use my browser as you would yours, then press Done.', status: 'You have my browser' },
    lost: { title: 'I lost you for a moment', body: 'The connection to my browser dropped.', status: 'Connection lost' },
    passed: { eyebrow: 'All set', title: 'Thank you!', body: 'That did it. I’m back on it.' },
    answered: { eyebrow: 'All set', title: 'Thank you!', body: 'The page moved on after your answer. I’m back on it.' },
    cleared: { eyebrow: 'Hmm', title: 'The box is gone', body: 'It may have passed, or the page moved on. If I still need you, it shows up here again.' },
    declined: { eyebrow: 'No problem', title: 'I’ll manage', body: 'I’ll let my task know you skipped this one.' },
    expired: { eyebrow: 'Timed out', title: 'I stopped waiting', body: 'If I still need you, it shows up here again.' },
    away: { eyebrow: 'Nobody there', title: 'I went on without you', body: 'Nothing happened here for a few minutes, so I took my browser back and carry on with other work. If I still need you, it shows up here again.' },
    done: { eyebrow: 'Got it back', title: 'Thanks!', body: 'I have my browser again and carry on.' },
    gone: { eyebrow: 'Link expired', title: 'This link has expired', body: 'Ask your agent for a new standby link.' },
  },
  zh: {
    doc: 'Agent 待命', you: '你的 agent', standbyEye: '待命中', checkEye: '需要你', fullEye: '浏览器交给你了',
    live: '已连接', liveOff: '重连中…', liveGone: '已失效',
    crumb: '#{id}', agentNo: 'Agent #{id}', tee: 'TEE 认证',
    alertsBtn: '开启声音和通知', alertsOn: '提醒已开启', lastline: '上一次：{what} · {outcome} · {ago}', ago: { s: '刚刚', m: '{n} 分钟前', h: '{n} 小时前' },
    whatCheck: '{host} 的 {provider} 验证', whatFull: '{host} 的整页交接',
    outcomeWord: { passed: '已通过', answered: '已作答', cleared: '框消失了', declined: '没做', expired: '超时', away: '没人在', done: '已交还' },
    label: '只共享这一块', doneBtn: '完成 · 交还', kbhint: '点网页里的输入框直接打字，中文和粘贴都可以', kblabel: '在 agent 的浏览器里输入',
    notnow: '这次不帮', reload: '重新连接', wait: '我再等 {m} 分钟', waitSoon: '不到 1 分钟了',
    note: { idle: '这个链接 12 小时不用就失效，请勿转发。', check: '不会发送键盘和剪贴板。验证一过，我马上接手。', full: '你在这里的操作都发生在我的浏览器里。做完点"完成"交还。' },
    notify: { check: '{host} 的 {provider} 验证', full: '接手浏览器：{reason}', title: '{name} 需要你' },
    pokes: ['别点我啦，点下面那个框 👇', '我就在这儿等你 :)', 'Agent #{id} 报到！'],
    idle: { title: '现在没有需要你的事', body: '保持这个页面打开就行。我遇到人机验证时，它会马上出现在这里。' },
    connecting: { title: '稍等，正在打开我的浏览器', body: '马上接给你。', status: '连接中…' },
    check: { title: '我在 {host} 卡住了', body: '网站要确认操作的是真人，这一步我不能自己答。能帮我做一下吗？', status: '已连上 · 在框里作答就行' },
    full: { title: '{reason}', body: '像用自己的浏览器一样操作，做完点"完成"。', status: '浏览器在你手上' },
    lost: { title: '连接断了一下', body: '和我浏览器的连接断开了。', status: '连接已断开' },
    passed: { eyebrow: '搞定', title: '谢谢你！', body: '验证通过了，我继续往下做。' },
    answered: { eyebrow: '搞定', title: '谢谢你！', body: '你答完后页面就往下走了，我继续往下做。' },
    cleared: { eyebrow: '嗯？', title: '验证框不见了', body: '可能已经通过，也可能页面已经往下走了。如果还需要你，会再出现在这里。' },
    declined: { eyebrow: '没关系', title: '我自己想办法', body: '我会告诉任务这一步你没做。' },
    expired: { eyebrow: '超时了', title: '我不等啦', body: '如果还需要你，会再出现在这里。' },
    away: { eyebrow: '好像没人在', title: '我先去做别的了', body: '这里几分钟都没有动静，我把浏览器收回来，先做别的事。如果还需要你，会再出现在这里。' },
    done: { eyebrow: '收到', title: '谢谢！', body: '浏览器回到我手上了，我继续往下做。' },
    gone: { eyebrow: '链接已失效', title: '这个链接已失效', body: '请让 agent 给你一个新的待命链接。' },
  },
}
const T = STR[lang]
document.documentElement.lang = lang
const $ = (id) => document.getElementById(id)
const page = $('page'), frame = $('frame'), scr = $('screen'), bot = $('bot')
const base = location.pathname, q = '?t=' + encodeURIComponent(params.get('t') || '')
const fill = (s, v) => String(s).replace(/\{(\w+)\}/g, (_, k) => (v[k] ?? ''))
const OVER = ['passed', 'answered', 'cleared', 'declined', 'expired', 'away', 'done', 'gone']

// ---- who is asking: this agent's AgentDNA identity, when the server could read it ----
const A = cfg.agent || {}
const short = (A.name || '').replace(/\s*\([^)]*\)\s*$/, '').trim() // "PM Expert dev (harness 899d952c)" -> "PM Expert dev"
const who = short || T.you
const img = /^(data:image\/|https:\/\/)/.test(A.image || '') ? A.image : ''
if (img) { $('pfpimg').src = img; $('pfpimg').hidden = false; $('pfpmark').hidden = true; $('navimg').src = img; $('navimg').hidden = false; $('navmark').hidden = true }
$('navname').textContent = who; if (A.name) $('navname').title = A.name
if (A.id) {
  $('crumb').textContent = fill(T.crumb, { id: A.id }); $('agentno').textContent = '#' + A.id; $('idcard').hidden = false
  const id = $('ident'); const add = (el) => { if (id.childElementCount) { const s = document.createElement('span'); s.className = 'sep'; s.textContent = '·'; id.append(s) } id.append(el) }
  const el = (tag, text, cls) => { const e = document.createElement(tag); e.textContent = text; if (cls) e.className = cls; return e }
  add(el('span', fill(T.agentNo, { id: A.id })))
  if (A.seal) { const c = el('code', A.seal.slice(0, 6) + '…' + A.seal.slice(-4)); c.title = A.seal; add(c) }
  if (A.tee) add(el('span', T.tee, 'tee'))
  id.hidden = false
}
$('label').textContent = T.label; $('done').textContent = T.doneBtn; $('kbhint').textContent = T.kbhint; $('kb').setAttribute('aria-label', T.kblabel)
$('notnow').textContent = T.notnow; $('reload').textContent = T.reload; $('reload').onclick = () => location.reload()

// ---- what the page shows -------------------------------------------------------------
let state = '', hs = null, over = false // hs: the hand-off on screen ({ id, phase, host, provider, reason, region })
function title(text) {
  const h1 = $('title'); h1.textContent = ''
  for (const part of text.split(/(\{host\})/)) {
    if (part === '{host}') { const b = document.createElement('b'); b.textContent = hs?.host || ''; h1.append(b) } else if (part) h1.append(fill(part, { reason: hs?.reason || '' }))
  }
  if (state === 'connecting') { const d = document.createElement('span'); d.className = 'typing'; d.innerHTML = '<i></i><i></i><i></i>'; h1.append(d) }
}
function show(s) {
  state = s; page.dataset.state = s
  const k = T[s]
  const view = s === 'idle' ? 'idle' : OVER.includes(s) ? 'over' : hs?.phase === 'full' ? 'full' : 'check'
  page.classList.remove('view-idle', 'view-check', 'view-full'); if (view !== 'over') page.classList.add('view-' + view)
  page.classList.toggle('over', view === 'over')
  page.classList.toggle('tall', view === 'check' && (hs?.region?.h || 0) > 360)
  $('eyebrow').textContent = k.eyebrow || fill(view === 'idle' ? T.standbyEye : view === 'full' ? T.fullEye : T.checkEye, { name: who })
  if (view === 'check' && hs?.provider) { const c = document.createElement('span'); c.className = 'chip'; c.textContent = hs.provider; $('eyebrow').append(c) }
  title(k.title); $('body').textContent = k.body
  if (hs?.host) $('hostname').textContent = hs.host
  if (k.status) $('status').textContent = k.status
  $('note').textContent = T.note[view === 'full' ? 'full' : view === 'check' ? 'check' : 'idle']
  if (!flashing) document.title = view === 'idle' ? `${who} · ${T.doc}` : view === 'over' ? k.title : fill(T.notify.title, { name: who })
  if (s === 'passed' || s === 'done') confetti()
}
function size() {
  if (hs?.phase === 'check' && hs.region) { frame.style.width = hs.region.w + 'px'; frame.style.height = hs.region.h + 'px'; page.style.setProperty('--cw', Math.max(580, hs.region.w + 110) + 'px') }
  else { frame.style.width = ''; frame.style.height = ''; page.style.removeProperty('--cw') }
}
const place = () => { const d = scr.firstElementChild; if (d && hs?.phase === 'check' && hs.region && cfg.vnc) { d.scrollLeft = hs.region.x; d.scrollTop = hs.region.y } }

// ---- alerts: a chime, a flashing title, a notification ------------------------------------
let audio = null, flashing = 0
try { if (localStorage.getItem('bl-alerts') === '1' && 'Notification' in window && Notification.permission === 'granted') { $('alertson').textContent = T.alertsOn; $('alertson').hidden = false } } catch {}
$('alerts').textContent = T.alertsBtn
$('alerts').onclick = async () => {
  try { audio = audio || new AudioContext(); await audio.resume() } catch {}
  try { if ('Notification' in window && Notification.permission === 'default') await Notification.requestPermission() } catch {}
  try { localStorage.setItem('bl-alerts', '1') } catch {}
  $('alerts').hidden = true; $('alertson').textContent = T.alertsOn; $('alertson').hidden = false
  chime()
}
addEventListener('pointerdown', () => { try { audio = audio || new AudioContext(); audio.resume() } catch {} }, { once: true, capture: true })
function chime() {
  if (!audio || audio.state !== 'running') return
  const t0 = audio.currentTime
  for (const [f, at] of [[880, 0], [1320, 0.16]]) {
    const o = audio.createOscillator(); const g = audio.createGain(); o.type = 'sine'; o.frequency.value = f
    g.gain.setValueAtTime(0.0001, t0 + at); g.gain.exponentialRampToValueAtTime(0.25, t0 + at + 0.02); g.gain.exponentialRampToValueAtTime(0.0001, t0 + at + 0.3)
    o.connect(g).connect(audio.destination); o.start(t0 + at); o.stop(t0 + at + 0.32)
  }
}
function alertOwner() {
  chime()
  try { navigator.vibrate?.([120, 60, 120]) } catch {}
  const body = hs.phase === 'check' ? fill(T.notify.check, { provider: hs.provider, host: hs.host }) : fill(T.notify.full, { reason: hs.reason || '' })
  try { if (document.hidden && 'Notification' in window && Notification.permission === 'granted') { const n = new Notification(fill(T.notify.title, { name: who }), { body, icon: img || undefined, tag: 'browser-live' }); n.onclick = () => { focus(); n.close() } } } catch {}
  if (document.hidden && !flashing) {
    const plain = document.title; let on = false
    flashing = setInterval(() => { on = !on; document.title = on ? '🔔 ' + fill(T.notify.title, { name: who }) : plain; if (!document.hidden) { clearInterval(flashing); flashing = 0; show(state) } }, 1000)
  }
}

// ---- the live view (noVNC), or screenshots without VNC ---------------------------------------
let rfb = null, shotTimer = 0
const RFBReady = cfg.vnc ? new Promise((r) => { const c = () => (window.RFB ? r(window.RFB) : setTimeout(c, 20)); c() }) : null // the bundle sets window.RFB after its own top-level await
function disconnect() {
  try { document.activeElement === $('kb') && $('kb').blur() } catch {}
  try { rfb && rfb.disconnect() } catch {}
  rfb = null; clearInterval(shotTimer); shotTimer = 0; scr.replaceChildren()
}
async function connect() {
  disconnect()
  const mine = hs.id
  if (!cfg.vnc) return shots(mine)
  const RFB = await RFBReady
  if (!hs || hs.id !== mine) return
  rfb = new RFB(scr, (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + base + '/ws' + q, { wsProtocols: ['binary'] })
  Object.assign(rfb, hs.phase === 'check'
    ? { scaleViewport: false, clipViewport: false, resizeSession: false, focusOnClick: false, showDotCursor: true, qualityLevel: 8, compressionLevel: 2 }
    : { scaleViewport: true, resizeSession: false, focusOnClick: false, qualityLevel: 6, compressionLevel: 2 })
  rfb.addEventListener('connect', () => { place(); setTimeout(place, 200); firstFrame(mine) })
  rfb.addEventListener('disconnect', () => { if (hs && hs.id === mine && !over) show('lost') })
}
// "Live" once pixels are actually on the canvas, not just when the socket opens.
function firstFrame(mine) {
  const c = scr.querySelector('canvas'); let n = 0
  const tick = () => {
    if (!hs || hs.id !== mine || over || state === 'lost') return // a dropped view stays shown as lost
    try {
      const r = hs.phase === 'check' && hs.region ? hs.region : { x: 0, y: 0, w: c.width, h: c.height }
      if (c.getContext('2d').getImageData(r.x + (r.w >> 1), r.y + (r.h >> 1), 1, 1).data[3] > 0) return show(hs.phase)
    } catch {}
    if (++n > 120) return show(hs.phase)
    setTimeout(tick, 150)
  }
  tick()
}
function shots(mine) {
  const im = document.createElement('img'); im.className = 'shot'; im.alt = ''; im.draggable = false; scr.replaceChildren(im)
  let busy = false
  shotTimer = setInterval(async () => {
    if (busy || !hs || hs.id !== mine) return
    busy = true
    try {
      const r = await fetch(base + '/frame' + q + '&_=' + Date.now())
      if (r.ok) { const u = URL.createObjectURL(await r.blob()); const o = im.src; im.src = u; if (o.startsWith('blob:')) URL.revokeObjectURL(o); if (state === 'connecting' || state === 'lost') show(hs.phase) }
    } catch {} finally { busy = false }
  }, 450)
  // A click is one request; a drag is recorded and replayed with its timing (the sandbox is far away).
  const pos = (e) => { const b = im.getBoundingClientRect(); const nw = im.naturalWidth || b.width, nh = im.naturalHeight || b.height; const s = Math.min(b.width / nw, b.height / nh); const ox = (b.width - nw * s) / 2, oy = (b.height - nh * s) / 2; return [(e.clientX - b.left - ox) / (nw * s), (e.clientY - b.top - oy) / (nh * s)] }
  let pts = null, t0 = 0
  im.addEventListener('pointerdown', (e) => { e.preventDefault(); try { im.setPointerCapture(e.pointerId) } catch {} t0 = performance.now(); pts = [[...pos(e), 0]] })
  im.addEventListener('pointermove', (e) => { if (pts) pts.push([...pos(e), Math.round(performance.now() - t0)]) })
  const up = (e) => { if (!pts) return; const p = pos(e); const s = pts[0]; const moved = Math.hypot(p[0] - s[0], p[1] - s[1]) > 0.01; post(moved ? { type: 'drag', points: [...pts, [...p, Math.round(performance.now() - t0)]].slice(0, 400) } : { type: 'click', x: s[0], y: s[1] }); pts = null }
  im.addEventListener('pointerup', up); im.addEventListener('pointercancel', up)
}
const post = (o) => fetch(base + '/input' + q, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(o) }).catch(() => {})

// ---- typing straight into the whole browser -------------------------------------------------
// A hidden text field over the view takes the owner's keys once they click or tap the page, so an
// input method (Chinese and the like), a phone's keyboard and paste all work. Everything goes one
// way, so it lands in the order typed: over VNC as keysyms (a character outside Latin-1 as its
// Unicode keysym, which Xvnc maps on the fly), or, without VNC, through DevTools (text, and the
// keys input.mjs knows). Two ways would race: DevTools text can overtake keys still on their way
// through the X server. A zero-width character stays in the field so a phone's Backspace, which
// arrives as an edit rather than a key, always has something to delete.
const kb = $('kb'), Z = '\u200b'
const KEYSYM = { Enter: 0xff0d, Backspace: 0xff08, Tab: 0xff09, Escape: 0xff1b, Delete: 0xffff, ArrowLeft: 0xff51, ArrowUp: 0xff52, ArrowRight: 0xff53, ArrowDown: 0xff54, Home: 0xff50, End: 0xff57, PageUp: 0xff55, PageDown: 0xff56, Insert: 0xff63 }
for (let i = 1; i <= 12; i++) KEYSYM['F' + i] = 0xffbd + i
const MOD = { Shift: 0xffe1, Control: 0xffe3 }
let kq = Promise.resolve()
const queue = (f) => { kq = kq.then(f).catch(() => {}) }
const typing = () => hs?.phase === 'full' && !over && (state === 'full' || state === 'connecting')
const keysymOf = (ch) => { const cp = ch.codePointAt(0); return ch === '\n' ? KEYSYM.Enter : ch === '\t' ? KEYSYM.Tab : cp < 0x100 ? cp : 0x01000000 + cp }
// Without VNC each piece is a request to the far-away sandbox: what is typed while one is on its
// way joins the next one (a key closes it, so nothing overtakes the key).
let batch = null
function sendText(s) {
  if (!s || !typing()) return
  if (rfb) return queue(() => { if (rfb) for (const ch of s.replace(/\r\n?/g, '\n')) rfb.sendKey(keysymOf(ch)) })
  if (batch) { batch.text += s; return }
  const b = batch = { text: s }
  queue(() => { if (batch === b) batch = null; return post({ type: 'text', text: b.text }) })
}
function sendKey(key, mods = []) {
  if (!typing()) return
  batch = null
  if (rfb) return queue(() => { if (!rfb) return; const m = mods.map((k) => MOD[k]); for (const k of m) rfb.sendKey(k, null, true); rfb.sendKey(typeof key === 'number' ? key : KEYSYM[key]); for (const k of m.reverse()) rfb.sendKey(k, null, false) })
  if (typeof key === 'string' && !mods.length) queue(() => post({ type: 'key', key }))
}
const reset = () => { kb.value = Z; try { kb.setSelectionRange(1, 1) } catch {} }
function flush() {
  const v = kb.value
  if (!v.startsWith(Z)) sendKey('Backspace') // the zero-width character went: a phone's Backspace
  else { const t = v.slice(Z.length); if (t === '\n') sendKey('Enter'); else sendText(t) }
  reset()
}
kb.addEventListener('keydown', (e) => {
  if (e.isComposing || e.keyCode === 229) return // an input method is at work: its result comes as text
  const ctl = e.ctrlKey || e.metaKey // Cmd on a Mac stands for Ctrl in the agent's (Linux) browser
  if (KEYSYM[e.key]) { e.preventDefault(); sendKey(e.key, [...(e.shiftKey ? ['Shift'] : []), ...(ctl ? ['Control'] : [])]); return }
  if (ctl && e.key.length === 1) {
    if (/^v$/i.test(e.key)) return // paste: the field takes it, and it goes in as text
    e.preventDefault(); sendKey(e.key.toLowerCase().charCodeAt(0), [...(e.shiftKey ? ['Shift'] : []), 'Control'])
  }
})
kb.addEventListener('input', (e) => { if (!e.isComposing) flush() })
kb.addEventListener('compositionstart', () => kb.classList.add('composing'))
kb.addEventListener('compositionend', () => { kb.classList.remove('composing'); setTimeout(flush, 0) })
// A click or tap on the page puts the keyboard there (where an input method shows its candidates).
// Pressed on the view, released anywhere: noVNC lays a capture layer over the window while a
// button is down, so the release lands on that layer, not on the view.
let pressed = false
frame.addEventListener('pointerdown', () => { pressed = hs?.phase === 'full' && !over }, true)
addEventListener('pointerup', (e) => {
  if (!pressed) return
  pressed = false
  if (hs?.phase !== 'full' || over) return
  const b = frame.getBoundingClientRect()
  kb.style.left = Math.min(b.width - 260, Math.max(0, e.clientX - b.left)) + 'px'; kb.style.top = Math.min(b.height - 40, Math.max(0, e.clientY - b.top + 14)) + 'px'
  if (kb.value !== Z) reset()
  kb.focus({ preventScroll: true })
}, true)
// Done after what was typed has landed: a hand-back never cuts off the last keys.
$('done').onclick = () => { const id = hs?.id; if (id) queue(() => post({ type: 'done', id })) }
$('notnow').onclick = () => hs && post({ type: 'giveup', id: hs.id })
// The owner's pointer or keys on the page while a hand-off is on: tell the server
// they are here, or it gives the hand-off back to the agent a few minutes after
// the last one. Capture phase: the live view stops its events from bubbling.
// Again after 5 s until the server's state says it heard, then every 30 s.
const here = () => { if (hs && !over && Date.now() - (hs.told || 0) > (hs.touched ? 30000 : 5000)) { hs.told = Date.now(); post({ type: 'here', id: hs.id }) } }
for (const t of ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart']) addEventListener(t, here, { capture: true, passive: true })

// ---- the agent's avatar: poke it ------------------------------------------------------------
let pokes = 0, pokeTimer = 0
bot.addEventListener('click', () => {
  bot.classList.remove('poked'); void bot.offsetWidth; bot.classList.add('poked')
  if (state === 'passed' || state === 'done') return confetti()
  if (state !== 'check' && state !== 'connecting') return
  const b = $('body'); b.textContent = fill(T.pokes[pokes++ % T.pokes.length], { id: A.id || '?' }); b.classList.add('poke')
  clearTimeout(pokeTimer); pokeTimer = setTimeout(() => { b.classList.remove('poke'); if (T[state]) b.textContent = T[state].body }, 2600)
})
bot.addEventListener('animationend', (e) => { if (e.animationName === 'poke') bot.classList.remove('poked') })
function confetti() {
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return
  const cv = $('confetti'); const ctx = cv.getContext('2d'); const dpr = devicePixelRatio || 1
  const W = cv.width = innerWidth * dpr; const H = cv.height = innerHeight * dpr; cv.style.display = 'block'
  const r = bot.getBoundingClientRect(); const ox = (r.left + r.width / 2) * dpr; const oy = (r.top + r.height * 0.3) * dpr
  const colors = ['#5b5bd6', '#16a05a', '#df8a00', '#8d8ef7', '#c9c9c4']
  const ps = Array.from({ length: 46 }, () => ({ x: ox, y: oy, vx: (Math.random() - 0.5) * 13 * dpr, vy: (-Math.random() * 11 - 4) * dpr, s: (4 + Math.random() * 5) * dpr, a: Math.random() * 6, va: (Math.random() - 0.5) * 0.3, c: colors[Math.floor(Math.random() * colors.length)] }))
  const t0 = performance.now()
  const step = (now) => {
    const el = now - t0; ctx.clearRect(0, 0, W, H)
    for (const p of ps) { p.vy += 0.33 * dpr; p.vx *= 0.99; p.x += p.vx; p.y += p.vy; p.a += p.va; ctx.save(); ctx.translate(p.x, p.y); ctx.rotate(p.a); ctx.globalAlpha = Math.max(0, 1 - el / 1900); ctx.fillStyle = p.c; ctx.fillRect(-p.s / 2, -p.s / 3, p.s, p.s * 0.66); ctx.restore() }
    if (el < 1900) requestAnimationFrame(step); else cv.style.display = 'none'
  }
  requestAnimationFrame(step)
}

// ---- following the server ---------------------------------------------------------------------
function agoText(ms) { const s = ms / 1000; return s < 60 ? T.ago.s : s < 3600 ? fill(T.ago.m, { n: Math.round(s / 60) }) : fill(T.ago.h, { n: Math.round(s / 3600) }) }
function lastline(last) {
  if (!last) { $('lastline').hidden = true; return }
  const w = last.mode === 'check' ? fill(T.whatCheck, { provider: last.provider || '', host: last.host || '' }) : fill(T.whatFull, { host: last.host || '' })
  $('lastline').textContent = fill(T.lastline, { what: w, outcome: T.outcomeWord[last.outcome] || last.outcome, ago: agoText(Date.now() - last.at) }); $('lastline').hidden = false
}
let backToIdle = 0, boot = ''
// One state from the server (pushed on the events socket, or polled).
function apply(s) {
  // The server restarted (a new version, maybe): load its page script.
  if (s.boot && boot && s.boot !== boot) return location.reload()
  // the agent's card was read after this page loaded: show its name and avatar (only while nothing is handed over)
  if (typeof s.agentRev === 'number' && s.agentRev !== (A.rev || 0) && s.phase === 'idle') return location.reload()
  boot = s.boot || boot
  if (hs && s.id === hs.id) hs.touched = !!s.touched
  if (s.phase === 'check' || s.phase === 'full') {
    if (!hs || hs.id !== s.id) { // a new hand-off
      clearTimeout(backToIdle); over = false
      hs = { id: s.id, phase: s.phase, host: s.host, provider: s.provider, reason: s.reason, region: s.region }
      size(); show('connecting'); alertOwner(); connect()
    } else if (s.region && JSON.stringify(s.region) !== JSON.stringify(hs.region)) { hs.region = s.region; size(); place(); page.classList.toggle('tall', s.region.h > 360) }
    if (s.expiresIn != null) $('wait').textContent = s.expiresIn < 60 ? T.waitSoon : fill(T.wait, { m: Math.ceil(s.expiresIn / 60) })
  } else if (hs && !over) { // the hand-off on screen ended
    over = true; disconnect()
    const out = s.last && s.last.id === hs.id ? s.last.outcome : 'cleared'
    show(T[out] ? out : 'cleared')
    backToIdle = setTimeout(() => { hs = null; over = false; size(); show('idle'); lastline(s.last) }, 4500)
  } else if (!hs && state !== 'idle' && state !== 'gone') { size(); show('idle') }
  if (!hs) lastline(s.last)
}
const expired = () => { disconnect(); hs = null; over = true; polled = false; events = null; show('gone'); live() }
// The events socket: hand-offs arrive at once, background tab included; its being open tells the
// server the owner is here. Polling stays as the fallback (slow while the socket is open).
let events = null, polled = false
function live() { const on = state !== 'gone' && (!!events || polled); $('live').classList.toggle('off', !on); $('livetext').textContent = on ? T.live : state === 'gone' ? T.liveGone : T.liveOff }
function listen() {
  if (state === 'gone') return
  let ws
  try { ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + base + '/events' + q) } catch { return setTimeout(listen, 5000) }
  ws.onopen = () => { events = ws; live() }
  ws.onmessage = (e) => { try { apply(JSON.parse(e.data)) } catch {} }
  ws.onclose = () => { if (events === ws) events = null; live(); setTimeout(listen, 3000) }
}
async function poll() {
  try {
    const r = await fetch(base + '/state' + q, { cache: 'no-store' })
    if (r.status === 403) return expired()
    polled = r.ok
    if (r.ok) apply(await r.json())
  } catch { polled = false }
  live()
  setTimeout(poll, events ? 5000 : 700)
}
show('idle'); live(); poll(); listen()
