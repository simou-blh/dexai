// Animated DNS scene behind the dashboard. Decoration only: it receives a state and colours, and reads nothing else.
// One layer per page (window[KEY]); Streamlit calls the default export again when the state changes.
// Nothing here is ever drawn as blocked: DEXAI is dry-run only, so an attack shows "alert raised" and the packets still leave.
const KEY = "__dexaiNetworkBackground"
const FRAME_MS = 1000 / 30
const FADE_S = 0.9                       // time constant of the change between two states
const STILL_T = 3.1                      // the moment shown when the user prefers reduced motion
const NAMES = ["mzxw6ytboi4dcmrt.k7.t1.test", "nbswy3dpeb3w64tm.k8.t1.test", "ov2gk5dfon2c4ylu.k9.t1.test", "onxw2zjamnuxa5dp.l1.t1.test"]   // made up; .test is a reserved ending
const HOSTS = [0.19, 0.34, 0.49, 0.67, 0.82]                          // heights, as a share of the window
const INFECTED = 2, SWITCH = 0.585
const DOWN = { resolver: 0.18, detector: 0.35, firewall: 0.52, internet: 0.69, attacker: 0.86 }
const ROOM = 64                          // a margin narrower than this gets no node and no label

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
  document.body.prepend(layer)
  document.documentElement.classList.add("dx-net")

  const ctx = canvas.getContext("2d")
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)")
  const weight = { SAFE: 1, ATTACK: 0, REVIEW: 0 }
  let target = "SAFE", col = null, frame = 0, last = 0, clock = 0, leaving = 0
  let W = 0, H = 0, left = 0, L = 0, R = 0, at = {}, size = 1, tight = true, shown = false

  // Every node and every label stands in the two margins beside the page column [L, R], which stay free while the page scrolls.
  // Only wires and small dots cross the column, under the vignette.
  function layout() {
    W = window.innerWidth
    H = window.innerHeight
    const bar = document.querySelector('[data-testid="stSidebar"]'), main = document.querySelector('[data-testid="stMainBlockContainer"]')
    const edge = bar ? bar.getBoundingClientRect().right : 0
    left = edge > 0 && edge < W * 0.5 ? edge : 0
    const box = main?.getBoundingClientRect(), pad = main && getComputedStyle(main)
    L = box ? box.left + parseFloat(pad.paddingLeft) : left
    R = box ? box.right - parseFloat(pad.paddingRight) : W
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5)
    if (canvas.width !== Math.round(W * dpr) || canvas.height !== Math.round(H * dpr)) {
      canvas.width = Math.round(W * dpr)
      canvas.height = Math.round(H * dpr)
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    const ml = L - left, mr = W - R
    shown = Math.min(ml, mr) >= ROOM
    tight = Math.min(ml, mr) < 150
    size = tight ? 0.8 : 1.12
    const hx = left + (tight ? 28 : ml * 0.32), bus = tight ? L - 20 : left + ml * 0.74
    const nx = tight ? W - 30 : W - mr * 0.42
    at = { hosts: HOSTS.map((h) => [hx, h * H]), bus, hub: [bus, SWITCH * H], lane: tight ? R + 13 : nx - 60 }
    for (const k in DOWN) at[k] = [nx, DOWN[k] * H]
  }

  const route = (i) => [at.hosts[i], [at.bus, at.hosts[i][1]], at.hub, at.resolver]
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

  // A label of one or more lines on a small dark plate. Its place is kept, so that a test can compare it with the text of the page.
  function words(lines, x, y, colour, px = 11, weightCss = 500, plate = true) {
    if (!shown) return
    ctx.font = `${weightCss} ${px}px system-ui, "Segoe UI", sans-serif`
    ctx.textAlign = "center"
    ctx.textBaseline = "middle"
    const w = Math.max(...lines.map((s) => ctx.measureText(s).width)), h = lines.length * (px + 2)
    if (plate) { ctx.fillStyle = css(col.base, 0.88); ctx.fillRect(x - w / 2 - 3, y - px / 2 - 2, w + 6, h + 2) }
    ctx.fillStyle = colour
    lines.forEach((s, i) => ctx.fillText(s, x, y + i * (px + 2)))
    api.labels.push({ text: lines.join(" "), x: x - w / 2, y: y - px / 2, w, h })
  }
  const two = (a, b) => (tight ? [a, b] : [`${a} ${b}`])

  function glow([x, y], r, colour, a) {
    if (a < 0.01) return
    const g = ctx.createRadialGradient(x, y, 0, x, y, r)
    g.addColorStop(0, css(colour, a))
    g.addColorStop(1, css(colour, 0))
    ctx.fillStyle = g
    ctx.fillRect(x - r, y - r, 2 * r, 2 * r)
  }

  function dot([x, y], r, fill) {
    ctx.beginPath()
    ctx.arc(x, y, r, 0, 7)
    ctx.fillStyle = fill
    ctx.fill()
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
    const small = tight ? 10 : 11
    api.labels = []
    ctx.clearRect(0, 0, W, H)
    const calm = mix(col.muted, col.cyan, 0.5)
    const node = mix(calm, col.amber, wr * 0.5)

    // The only light of the page: the state, weak, from the two sides.
    for (const [c, w, k] of [[col.cyan, ws, 0.10], [col.red, wa, 0.20], [col.amber, wr, 0.13]]) {
      glow([W, H * 0.62], Math.max(260, W * 0.24), c, k * w)
      glow([left, H * 0.5], Math.max(200, W * 0.16), c, 0.7 * k * w)
    }

    // Wires. The story: host, switch, resolver, DEXAI, firewall, internet DNS.
    const wire = css(node, 0.34)
    for (let i = 0; i < HOSTS.length; i++) line(route(i).slice(0, 3), wire, 1.2)
    line([at.hub, at.resolver, ...outside()], wire, 1.4)

    // Ordinary DNS: a query goes out, its answer comes back. Every second host is answered from the cache of the resolver.
    for (let i = 0; i < HOSTS.length; i++) {
      for (let n = 0; n < 2; n++) {
        const far = (i + n) % 2 === 0
        const path = far ? [...route(i), ...outside()] : route(i)
        const k = (t / (far ? 13 : 8) + i * 0.37 + n * 0.5) % 1
        if (k > 0.94) continue
        const out = k < 0.47
        const p = along(path, out ? k / 0.47 : 1 - (k - 0.47) / 0.47)
        const c = mix(out ? col.cyan : col.ink, col.amber, wr * 0.35)
        const a = 0.9 - 0.45 * wa
        glow(p, 9 * size, c, 0.45 * a)
        dot(p, 2.8 * size, css(c, a))
      }
    }

    // ATTACK: one host leaks through the normal DNS path to the attacker.
    const leak = [...route(INFECTED), ...outside(), at.attacker]
    if (wa > 0.02) {
      line(leak, css(col.red, 0.2 * wa), 6)
      line(leak, css(col.red, 0.85 * wa), 1.6)
      for (let i = 0; i < 9; i++) {
        const k = (t / 14 + i / 9) % 1
        dot(along(leak, k), 3.4 * size, css(mix(col.red, col.ink, 0.35), wa * Math.min(1, k * 20, (1 - k) * 20)))
      }
    }

    // Vignette: what crosses the page column stays a hint, so that text on it is easy to read.
    const soft = Math.min(90, (R - L) * 0.12), g = ctx.createLinearGradient(L, 0, R, 0)
    const stop = soft / Math.max(1, R - L)
    g.addColorStop(0, css(col.base, 0))
    g.addColorStop(stop, css(col.base, 0.80))
    g.addColorStop(1 - stop, css(col.base, 0.80))
    g.addColorStop(1, css(col.base, 0))
    ctx.fillStyle = g
    ctx.fillRect(L, 0, R - L, H)
    if (!shown) return

    const near = (tight ? 34 : 70) * size
    if (wa > 0.02) {
      glow(at.hosts[INFECTED], near, col.red, (0.25 + 0.2 * pulse) * wa)
      glow(at.detector, near, col.red, (0.25 + 0.2 * pulse) * wa)
    }

    // Nodes.
    const label = css(col.muted, 0.95)
    at.hosts.forEach((p, i) => computer(p, i === INFECTED ? mix(node, col.red, wa) : node, 0.85 - (i === INFECTED ? 0 : 0.3 * wa), size * 0.85))
    words(["hosts"], at.hosts[4][0], at.hosts[4][1] + 26 * size, label, small)
    if (wa > 0.02) words(two("infected", "host"), at.hosts[INFECTED][0], at.hosts[INFECTED][1] + 26 * size, css(col.red, wa), small, 600)
    const [sx, sy] = at.hub
    box(sx, sy, 40 * size, 16 * size, 4, css(node, 0.8), css(col.surface, 1))
    for (let i = -1.5; i < 2; i++) box(sx + i * 8 * size, sy, 4 * size, 4 * size, 1, null, css(node, 0.8))
    words(["switch"], sx, sy + 19 * size, label, small)

    const [rx, ry] = at.resolver
    for (let i = -1; i < 2; i++) {
      box(rx, ry + i * 14 * size, 44 * size, 12 * size, 3, css(node, 0.9), css(col.surface, 1))
      box(rx - 14 * size, ry + i * 14 * size, 4 * size, 4 * size, 2, null, css(node, 0.9))
    }
    words(two("DNS", "resolver"), rx, ry + 32 * size, label, small)

    const [dx, dy] = at.detector
    const dc = mix(mix(mix(node, col.cyan, 0.7), col.red, wa), col.amber, wr)
    const hexagon = (r, c, fill) => {
      ctx.beginPath()
      for (let i = 0; i < 6; i++) ctx.lineTo(dx + r * Math.cos(i * Math.PI / 3), dy + r * Math.sin(i * Math.PI / 3))
      ctx.closePath()
      if (fill) { ctx.fillStyle = fill; ctx.fill() }
      ctx.strokeStyle = c
      ctx.lineWidth = 2
      ctx.stroke()
    }
    if (wa > 0.02 && !reduced.matches) hexagon((29 + (tight ? 6 : 22) * ((t * 0.55) % 1)) * size, css(col.red, 0.6 * wa * (1 - ((t * 0.55) % 1))))
    hexagon(29 * size, css(dc, 1), css(col.surface, 1))
    words(["DEXAI"], dx, dy, css(dc, 1), 12 * size, 700, false)
    words(["detector"], dx, dy + 36 * size, label, small)
    const above = tight ? ["▲ alert", "raised"] : ["▲ alert raised"]
    if (wa > 0.02) words(above, dx, dy - 26 * size - above.length * (small + 3), css(col.red, wa), small + 1, 700)
    if (wr > 0.02) words(["◆ unsure"], dx, dy - 26 * size - small - 3, css(col.amber, wr), small + 1, 700)

    const [wx, wy] = at.firewall                               // keeps its calm colour in every state: it blocks nothing here
    line([[R + 4, wy], [W - 2, wy]], css(node, 0.3), 1.2, [3, 7])
    for (let r = -2; r < 3; r++) {
      for (const x of r % 2 ? [-12, 0, 12] : [-7, 7]) box(wx + x * size, wy + r * 9 * size, (r % 2 ? 10 : 12) * size, 7 * size, 1.5, css(node, 0.75), css(col.surface, 1))
    }
    words(["firewall"], wx, wy + 34 * size, label, small)
    if (!tight) {
      words(["inside"], W - 32, wy - 12, css(col.muted, 0.6), small)
      words(["outside"], W - 32, wy + 13, css(col.muted, 0.6), small)
    }

    const [cx, cy] = at.internet
    ctx.beginPath()
    ctx.arc(cx - 16 * size, cy + 6 * size, 12 * size, Math.PI / 2, Math.PI * 1.45)
    ctx.arc(cx - 2 * size, cy - 6 * size, 16 * size, Math.PI * 1.1, Math.PI * 1.85)
    ctx.arc(cx + 16 * size, cy + 5 * size, 13 * size, Math.PI * 1.45, Math.PI / 2)
    ctx.closePath()
    ctx.fillStyle = css(col.surface, 1)
    ctx.fill()
    ctx.strokeStyle = css(node, 0.9)
    ctx.lineWidth = 1.5
    ctx.stroke()
    words(["DNS"], cx, cy + 4 * size, css(node, 1), 11 * size, 600, false)
    words(two("internet", "DNS"), cx, cy + 32 * size, label, small)

    // REVIEW: a possible link around the normal path that nobody has confirmed. No packet is ever drawn on it.
    const [ax, ay] = at.attacker
    if (wr > 0.02) {
      const q = [at.lane, cy]
      ctx.beginPath()
      ctx.moveTo(ax - 20 * size, ay)
      ctx.arcTo(at.lane, ay, at.lane, cy, 12)
      ctx.arcTo(at.lane, wy, wx - 20 * size, wy, 12)
      ctx.lineTo(wx - 20 * size, wy)
      ctx.strokeStyle = css(col.amber, 0.85 * wr)
      ctx.lineWidth = 1.7
      ctx.setLineDash([7, 6])
      ctx.stroke()
      ctx.setLineDash([])
      glow(q, 30 * size, col.amber, (0.2 + 0.2 * pulse) * wr)
      dot(q, 11 * size, css(col.surface, wr))
      ctx.strokeStyle = css(col.amber, wr)
      ctx.stroke()
      words(["?"], q[0], q[1] + 1, css(col.amber, wr), 15 * size, 700, false)
    }

    const ac = mix(mix(col.muted, col.red, wa), col.amber, wr)
    computer(at.attacker, ac, 0.35 + 0.6 * wa + 0.4 * wr, size)
    words(two("attacker", "PC"), ax, ay + 28 * size, css(ac, 0.55 + 0.45 * Math.max(wa, wr)), small)

    // Long coded names leave beside the wire, downwards to the attacker. They are upright, so that they never reach the page column.
    if (wa > 0.02) {
      const font = `600 ${tight ? 10 : 11}px Consolas, ui-monospace, monospace`
      ctx.font = font
      const long = ctx.measureText(NAMES[0]).width + 16, from = 66 + long / 2, to = Math.min(H - long / 2 - 4, ay + 10)
      const many = Math.max(1, Math.min(NAMES.length, Math.floor((to - from) / (long + 14)) + 1))
      for (let i = 0; i < many; i++) {
        const k = (t / 12 + i / many) % 1, y = from + k * (to - from), a = wa * Math.min(1, k * 8, (1 - k) * 8)
        ctx.save()
        ctx.translate(at.lane, y)
        ctx.rotate(Math.PI / 2)
        box(0, 0, long, 17, 8.5, css(col.red, 0.9 * a), css(mix(col.surface, col.red, 0.2), a))
        ctx.font = font
        ctx.textAlign = "center"
        ctx.textBaseline = "middle"
        ctx.fillStyle = css(col.ink, 0.92 * a)
        ctx.fillText(NAMES[i], 0, 0.5)
        ctx.restore()
        api.labels.push({ text: "tag", x: at.lane - 8.5, y: y - long / 2, w: 17, h: long })
      }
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
  let seen = []
  function follow() {                                          // the menu can be closed, opened and resized; the page column moves with it
    const now = ["stSidebar", "stMainBlockContainer"].map((k) => document.querySelector(`[data-testid="${k}"]`)).filter(Boolean)
    if (now.length === seen.length && now.every((e, i) => e === seen[i])) return
    forget()
    seen = now
    for (const e of seen) { watch.observe(e); e.addEventListener("transitionend", run) }
  }
  function forget() {
    for (const e of seen) { watch.unobserve(e); e.removeEventListener("transitionend", run) }
    seen = []
  }
  document.addEventListener("visibilitychange", run)
  reduced.addEventListener("change", run)

  const api = {
    frames: 0,
    labels: [],
    column: () => [L, R],
    weight,
    update(data) {
      clearTimeout(leaving)
      col = Object.fromEntries(Object.entries(data.colours).map(([k, v]) => [k, rgb(v)]))
      target = data.state in weight ? data.state : "SAFE"
      document.documentElement.dataset.dxState = data.state     // the accent colour of the page (ui.CSS)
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
      forget()
      layer.remove()
      delete document.documentElement.dataset.dxState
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
