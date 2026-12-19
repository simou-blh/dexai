// Animated DNS scene behind the dashboard. Decoration only: it receives a state and colours, and reads nothing else.
// One layer per page (window[KEY]); Streamlit calls the default export again when the state changes.
// Nothing here is ever drawn as blocked: DEXAI is dry-run only, so an attack shows "alert raised" and the packets still leave.
const KEY = "__dexaiNetworkBackground"
const FRAME_MS = 1000 / 30
const FADE_S = 0.9                       // time constant of the change between two states
const STILL_T = 3.1                      // the moment shown when the user prefers reduced motion
const NAMES = ["mzxw6ytboi4dcmrt.k7.t1.test", "nbswy3dpeb3w64tm.k8.t1.test", "ov2gk5dfon2c4ylu.k9.t1.test", "onxw2zjamnuxa5dp.l1.t1.test"]   // made up; .test is a reserved ending
const HOSTS = [0.20, 0.35, 0.50, 0.66, 0.82]    // heights, as a share of the window
const INFECTED = 2
const CONTENT = 1360, PADDING = 80        // width and side padding of the page column (ui.CSS): the margins beside it stay free

const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16))
const mix = (a, b, k) => a.map((v, i) => v + (b[i] - v) * k)
const css = (c, a = 1) => `rgba(${c.map(Math.round).join(",")},${a})`

function create() {
  const layer = document.createElement("div")
  layer.id = "dexai-net-bg"
  layer.setAttribute("aria-hidden", "true")
  layer.style.cssText = "position:fixed;inset:0;z-index:-1;pointer-events:none;overflow:hidden"
  const canvas = document.createElement("canvas")
  canvas.style.cssText = "width:100%;height:100%;display:block;pointer-events:none"
  layer.append(canvas)
  const badge = document.createElement("div")
  badge.id = "dexai-net-badge"
  badge.setAttribute("role", "status")
  const title = document.createElement("strong"), note = document.createElement("span")
  badge.append(title, note)
  document.body.prepend(layer)
  document.body.append(badge)
  document.documentElement.classList.add("dx-net")

  const ctx = canvas.getContext("2d")
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)")
  const weight = { SAFE: 1, ATTACK: 0, REVIEW: 0 }
  let target = "SAFE", col = null, frame = 0, last = 0, clock = 0, leaving = 0
  let W = 0, H = 0, left = 0, at = {}, size = 1

  function layout() {
    W = window.innerWidth
    H = window.innerHeight
    const bar = document.querySelector('[data-testid="stSidebar"]')
    const edge = bar ? bar.getBoundingClientRect().right : 0
    left = edge > 0 && edge < W * 0.5 ? edge : 0                 // the scene starts beside the menu, not under it
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5)
    if (canvas.width !== Math.round(W * dpr) || canvas.height !== Math.round(H * dpr)) {
      canvas.width = Math.round(W * dpr)
      canvas.height = Math.round(H * dpr)
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    // The parts that tell the story stand where the pages leave room: hosts and attacker in the margins,
    // detector, firewall and internet beside the title. The rest passes behind the cards.
    const main = W - left, margin = Math.max(0, main - CONTENT) / 2 + PADDING
    const x = (share) => left + share * main, top = 100
    at = { hosts: HOSTS.map((h) => [left + margin / 2, h * H]), s1: [x(0.19), 0.36 * H], s2: [x(0.19), 0.66 * H], resolver: [x(0.42), 0.455 * H],
      detector: [x(0.64), top], firewall: [x(0.78), top], internet: [x(0.91), top], attacker: [W - margin / 2, 0.72 * H] }
    size = Math.max(0.6, Math.min(1.25, (W - left) / 1150))
    badge.style.left = `${left + (W - left) / 2}px`
  }

  const route = (i) => [at.hosts[i], i < 2 ? at.s1 : at.s2, at.resolver]
  const outside = () => [at.detector, at.firewall, at.internet]

  function along(points, k) {
    const len = points.slice(1).map((p, i) => Math.hypot(p[0] - points[i][0], p[1] - points[i][1]))
    let d = k * len.reduce((a, b) => a + b, 0)
    for (let i = 0; i < len.length; i++) {
      if (d <= len[i] || i === len.length - 1) {
        const f = len[i] ? Math.min(1, d / len[i]) : 0
        return [points[i][0] + (points[i + 1][0] - points[i][0]) * f, points[i][1] + (points[i + 1][1] - points[i][1]) * f]
      }
      d -= len[i]
    }
  }

  function line(points, colour, width, dash = []) {
    ctx.beginPath()
    points.forEach((p, i) => (i ? ctx.lineTo(...p) : ctx.moveTo(...p)))
    ctx.strokeStyle = colour
    ctx.lineWidth = width
    ctx.setLineDash(dash)
    ctx.stroke()
    ctx.setLineDash([])
  }

  function box(x, y, w, h, r, stroke, fill) {
    ctx.beginPath()
    ctx.roundRect(x - w / 2, y - h / 2, w, h, r)
    if (fill) { ctx.fillStyle = fill; ctx.fill() }
    if (stroke) { ctx.strokeStyle = stroke; ctx.lineWidth = 1.6; ctx.stroke() }
  }

  function words(text, x, y, colour, px = 11, weightCss = 500) {
    ctx.font = `${weightCss} ${px}px system-ui, "Segoe UI", sans-serif`
    ctx.textAlign = "center"
    ctx.textBaseline = "middle"
    ctx.fillStyle = colour
    ctx.fillText(text, x, y)
  }

  function glow([x, y], r, colour, a) {
    if (a < 0.01) return
    const g = ctx.createRadialGradient(x, y, 0, x, y, r)
    g.addColorStop(0, css(colour, a))
    g.addColorStop(1, css(colour, 0))
    ctx.fillStyle = g
    ctx.fillRect(x - r, y - r, 2 * r, 2 * r)
  }

  function computer([x, y], c, a, s = size) {
    box(x, y - 3 * s, 38 * s, 26 * s, 4, css(c, a), css(col.surface, 0.9))
    line([[x - 11 * s, y - 7 * s], [x + 9 * s, y - 7 * s]], css(c, a * 0.6), 1.5)
    line([[x - 11 * s, y - 1 * s], [x + 3 * s, y - 1 * s]], css(c, a * 0.6), 1.5)
    line([[x, y + 10 * s], [x, y + 15 * s]], css(c, a), 1.6)
    line([[x - 9 * s, y + 16 * s], [x + 9 * s, y + 16 * s]], css(c, a), 1.6)
  }

  function draw() {
    const t = reduced.matches ? STILL_T : clock
    const { SAFE: ws, ATTACK: wa, REVIEW: wr } = weight
    const pulse = reduced.matches ? 0.7 : 0.5 + 0.5 * Math.sin(t * 2.6)
    ctx.clearRect(0, 0, W, H)
    const calm = mix(col.muted, col.blue, 0.65)
    const node = mix(calm, col.amber, wr * 0.55)
    const wire = css(node, 0.30)

    // Light of the state: wide, weak, and away from the middle of the page.
    glow([left + (W - left) * 0.5, H * 1.02], W * 0.5, col.blue, 0.10 * ws)
    glow(at.attacker, W * 0.36, col.red, 0.20 * wa)
    glow(at.attacker, W * 0.36, col.amber, 0.15 * wr)

    // Wires, and the perimeter at the firewall.
    for (let i = 0; i < HOSTS.length; i++) line(route(i), wire, 1.3)
    line([at.resolver, ...outside()], wire, 1.6)
    const fx = at.firewall[0]
    line([[fx, 48], [fx, H * 0.95]], css(node, 0.22), 1.2, [3, 9])
    words("inside", fx - 30, 56, css(col.muted, 0.55))
    words("outside", fx + 34, 56, css(col.muted, 0.55))

    // Ordinary DNS: a query goes out, its answer comes back. Every second host is answered from the cache of the resolver.
    for (let i = 0; i < HOSTS.length; i++) {
      for (let n = 0; n < 2; n++) {
        const far = (i + n) % 2 === 0
        const path = far ? [...route(i), ...outside()] : route(i)
        const k = (t / (far ? 11 : 6) + i * 0.37 + n * 0.5) % 1
        if (k > 0.94) continue
        const out = k < 0.47
        const p = along(path, out ? k / 0.47 : 1 - (k - 0.47) / 0.47)
        const c = mix(out ? col.blue : col.aqua, col.amber, wr * 0.35)
        const a = 0.95 - 0.45 * wa
        glow(p, 11 * size, c, 0.5 * a)
        ctx.beginPath()
        ctx.arc(p[0], p[1], 3.2 * size, 0, 7)
        ctx.fillStyle = css(c, a)
        ctx.fill()
      }
    }

    // ATTACK: one host leaks through the normal DNS path to the attacker.
    const leak = [...route(INFECTED), ...outside(), at.attacker]
    if (wa > 0.01) {
      line(leak, css(col.red, 0.22 * wa), 7)
      line(leak, css(col.red, 0.85 * wa), 1.8)
      glow(at.hosts[INFECTED], 70 * size, col.red, (0.25 + 0.2 * pulse) * wa)
      glow(at.detector, 90 * size, col.red, (0.25 + 0.2 * pulse) * wa)
    }

    // REVIEW: a possible link that nobody has confirmed. No packet is ever drawn on it.
    if (wr > 0.01) {
      const [x0, y0] = at.firewall, [x1, y1] = at.attacker
      const mx = x1 + 6, my = y0 + (y1 - y0) * 0.25
      ctx.beginPath()
      ctx.moveTo(x1, y1 - 24 * size)
      ctx.quadraticCurveTo(mx, my, x0, y0 + 24 * size)
      ctx.strokeStyle = css(col.amber, 0.8 * wr)
      ctx.lineWidth = 1.8
      ctx.setLineDash([9, 8])
      ctx.stroke()
      ctx.setLineDash([])
      const s = 0.3, curve = (a, b, c) => (1 - s) ** 2 * a + 2 * s * (1 - s) * b + s * s * c
      const q = [curve(x1, mx, x0), curve(y1 - 24 * size, my, y0 + 24 * size)]
      glow(q, 46 * size, col.amber, (0.2 + 0.2 * pulse) * wr)
      ctx.beginPath()
      ctx.arc(q[0], q[1], 15 * size, 0, 7)
      ctx.fillStyle = css(col.surface, wr)
      ctx.fill()
      ctx.strokeStyle = css(col.amber, wr)
      ctx.lineWidth = 1.8
      ctx.stroke()
      words("?", q[0], q[1] + 1, css(col.amber, wr), 18 * size, 700)
    }

    // Nodes.
    const label = css(col.muted, 0.85)
    at.hosts.forEach((p, i) => computer(p, i === INFECTED ? mix(node, col.red, wa) : node, 0.85 - (i === INFECTED ? 0 : 0.3 * wa), size * 0.85))
    words("hosts", at.hosts[4][0], at.hosts[4][1] + 30 * size, label)
    if (wa > 0.01) words("infected host", at.hosts[INFECTED][0], at.hosts[INFECTED][1] + 30 * size, css(col.red, wa), 11, 600)
    for (const [x, y] of [at.s1, at.s2]) {
      box(x, y, 42 * size, 16 * size, 4, css(node, 0.8), css(col.surface, 0.9))
      for (let i = -1.5; i < 2; i++) box(x + i * 8 * size, y, 4 * size, 4 * size, 1, null, css(node, 0.8))
    }
    words("switch", at.s1[0], at.s1[1] - 18 * size, label)
    const [rx, ry] = at.resolver
    for (let i = -1; i < 2; i++) {
      box(rx, ry + i * 14 * size, 46 * size, 12 * size, 3, css(node, 0.9), css(col.surface, 0.92))
      box(rx - 15 * size, ry + i * 14 * size, 4 * size, 4 * size, 2, null, css(col.aqua, 0.9))
    }
    words("DNS resolver", rx, ry + 34 * size, label)

    const [dx, dy] = at.detector
    const dc = mix(mix(mix(node, col.aqua, 0.6), col.red, wa), col.amber, wr)
    const hexagon = (r, c, fill) => {
      ctx.beginPath()
      for (let i = 0; i < 6; i++) ctx.lineTo(dx + r * Math.cos(i * Math.PI / 3), dy + r * Math.sin(i * Math.PI / 3))
      ctx.closePath()
      if (fill) { ctx.fillStyle = fill; ctx.fill() }
      ctx.strokeStyle = c
      ctx.lineWidth = 2
      ctx.stroke()
    }
    if (wa > 0.01 && !reduced.matches) hexagon((30 + 34 * ((t * 0.55) % 1)) * size, css(col.red, 0.6 * wa * (1 - ((t * 0.55) % 1))))
    hexagon(30 * size, css(dc, 1), css(col.surface, 0.94))
    words("DEXAI", dx, dy, css(dc, 1), 12 * size, 700)
    words("detector", dx, dy + 40 * size, label)
    if (wa > 0.01) words("▲ alert raised", dx, dy - 42 * size, css(col.red, wa), 13, 700)
    if (wr > 0.01) words("◆ unsure, a person checks", dx, dy - 42 * size, css(col.amber, wr), 12, 600)

    const [wx, wy] = at.firewall                               // keeps its calm colour in every state: it blocks nothing here
    for (let r = -2; r < 3; r++) {
      for (const x of r % 2 ? [-12, 0, 12] : [-7, 7]) box(wx + x * size, wy + r * 9 * size, (r % 2 ? 10 : 12) * size, 7 * size, 1.5, css(node, 0.75), css(col.surface, 0.92))
    }
    words("firewall", wx, wy + 34 * size, label)

    const [cx, cy] = at.internet
    ctx.beginPath()
    ctx.arc(cx - 20 * size, cy + 6 * size, 13 * size, Math.PI / 2, Math.PI * 1.45)
    ctx.arc(cx - 3 * size, cy - 6 * size, 18 * size, Math.PI * 1.1, Math.PI * 1.85)
    ctx.arc(cx + 20 * size, cy + 4 * size, 15 * size, Math.PI * 1.45, Math.PI / 2)
    ctx.closePath()
    ctx.fillStyle = css(col.surface, 0.92)
    ctx.fill()
    ctx.strokeStyle = css(node, 0.9)
    ctx.lineWidth = 1.6
    ctx.stroke()
    words("DNS", cx, cy + 4 * size, css(node, 1), 11 * size, 600)
    words("internet DNS", cx, cy + 34 * size, label)

    const ac = mix(mix(col.muted, col.red, wa), col.amber, wr)
    computer(at.attacker, ac, 0.28 + 0.65 * wa + 0.4 * wr, size * 1.1)
    words("attacker PC", at.attacker[0], at.attacker[1] + 32 * size, css(ac, 0.4 + 0.6 * Math.max(wa, wr)))

    // Long coded names on top of the nodes, always towards the attacker.
    if (wa > 0.01) {
      ctx.font = `600 ${11 * size}px Consolas, ui-monospace, monospace`
      NAMES.forEach((name, i) => {
        const k = (t / 13 + i / NAMES.length) % 1
        const a = wa * Math.min(1, k * 12, (1 - k) * 12)
        const [x, y] = along(leak, k)
        ctx.font = `600 ${11 * size}px Consolas, ui-monospace, monospace`
        const w = ctx.measureText(name).width + 18 * size
        const px = Math.min(W - w / 2 - 4, Math.max(left + w / 2 + 4, x))
        box(px, y, w, 20 * size, 10 * size, css(col.red, 0.95 * a), css(mix(col.surface, col.red, 0.22), 0.95 * a))
        ctx.textAlign = "center"
        ctx.textBaseline = "middle"
        ctx.fillStyle = css(col.ink, 0.92 * a)
        ctx.fillText(name, px, y + 0.5)
      })
    }
  }

  function settle(dt) {
    const f = reduced.matches ? 1 : 1 - Math.exp(-dt / FADE_S)
    for (const k in weight) weight[k] += ((k === target ? 1 : 0) - weight[k]) * f
  }

  function tick(now) {
    if (reduced.matches) return run()                          // the change event can be missed
    frame = requestAnimationFrame(tick)
    if (now - last < FRAME_MS - 2) return
    const dt = Math.min(0.1, (now - last) / 1000)
    last = now
    clock += dt
    settle(dt)
    api.frames++
    draw()
  }

  function run() {                                             // one place decides: moving, one still picture, or nothing
    cancelAnimationFrame(frame)
    frame = 0
    if (!col || document.hidden) return
    layout()
    if (reduced.matches) { settle(0); draw() } else { last = performance.now(); frame = requestAnimationFrame(tick) }
  }

  const watch = new ResizeObserver(run)
  watch.observe(document.documentElement)
  let bar = null
  function follow() {                                          // the menu can be closed, opened and resized
    const now = document.querySelector('[data-testid="stSidebar"]')
    if (now === bar) return
    if (bar) { watch.unobserve(bar); bar.removeEventListener("transitionend", run) }
    bar = now
    if (bar) { watch.observe(bar); bar.addEventListener("transitionend", run) }
  }
  document.addEventListener("visibilitychange", run)
  reduced.addEventListener("change", run)

  const api = {
    frames: 0,
    weight,
    update(data) {
      clearTimeout(leaving)
      col = Object.fromEntries(Object.entries(data.colours).map(([k, v]) => [k, rgb(v)]))
      target = data.state in weight ? data.state : "SAFE"
      badge.dataset.state = data.state
      if (title.textContent !== data.title) title.textContent = data.title        // text only, never HTML
      if (note.textContent !== data.note) note.textContent = data.note
      follow()
      run()
    },
    leave() { leaving = setTimeout(api.destroy, 2000) },       // a rerun can remount the component: keep the scene meanwhile
    destroy() {
      cancelAnimationFrame(frame)
      clearTimeout(leaving)
      watch.disconnect()
      document.removeEventListener("visibilitychange", run)
      reduced.removeEventListener("change", run)
      if (bar) bar.removeEventListener("transitionend", run)
      layer.remove()
      badge.remove()
      document.documentElement.classList.remove("dx-net")
      if (window[KEY] === api) delete window[KEY]
    },
  }
  return api
}

export default function ({ data }) {
  const scene = (window[KEY] ??= create())
  scene.update(data)
  return () => scene.leave()
}
