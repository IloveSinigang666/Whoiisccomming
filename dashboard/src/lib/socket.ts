import { bus } from './bus'
import type { FlowEvent, ThreatEvent, DeviceEvent, StatsSnapshot } from './types'

/**
 * Connects to the NetScope API WebSocket and forwards events onto the bus.
 * Flow events are batched; ts values are normalized to epoch ms here so every
 * consumer can treat `ts` uniformly.
 */
const WS_URL = (import.meta as any).env?.VITE_WS_URL ?? 'ws://localhost:8000/ws'

let ws: WebSocket | null = null
let retryTimer: ReturnType<typeof setTimeout> | null = null
let closed = false

function setConnected(ok: boolean) {
  bus.emit('conn', { connected: ok })
}
export function connect() {
  closed = false
  try {
    ws = new WebSocket(WS_URL)
  } catch {
    scheduleRetry()
    return
  }

  ws.onopen = () => setConnected(true)

  // R-perf v2: BATCH flow events. During bursts the WS delivers 30-50/sec and
  // 4 components (map, right panel, live traffic, action panel) re-render per
  // event. Buffer everything and flush ONCE every 350ms (~3 renders/sec) as a
  // single 'flows' array event. Stats and threats pass through unthrottled
  // (they're low-rate and drive numbers).
  let flowBuf: FlowEvent[] = []
  // wire truth: EVERY flow msg on the WS, counted pre-cap/pre-render.
  // Key insight: the collector aggregates per (remote,port,dir) per window, so
  // a one-port flood = few events with HUGE vol. The burst signal must weigh
  // bytes/sec, not events/sec.
  const wire: { t: number; b: number }[] = []
  let flushTimer: ReturnType<typeof setTimeout> | null = null
  const flushFlows = () => {
    flushTimer = null
    const t = Date.now()
    while (wire.length && t - wire[0].t > 2000) wire.shift()
    const n = wire.length
    const bytes = wire.reduce((s, w) => s + w.b, 0)
    bus.emit('rate', { fps: n / 2, kbps: bytes / 2 / 1024 })
    if (!flowBuf.length) return
    const batch = flowBuf
    flowBuf = []
    bus.emit('flows', batch)
  }
  // independent heartbeat flush: rate must DECAY to IDLE on silence, not
  // freeze on the last burst value (message-driven flushes stop when the
  // wire goes quiet — exactly when the card needs its final decay tick)
  const flushIv = setInterval(flushFlows, 350)

  // dead-line watchdog: a burst can get the browser evicted/queued server-side
  // and the socket then sits OPEN but silent forever (no traffic, rate frozen
  // red, only a refresh fixed it). Stats arrive every 5s — treat 15s of total
  // silence as a dead line and force a reconnect.
  let lastMsg = Date.now()
  const watchdog = setInterval(() => {
    if (ws && ws.readyState === WebSocket.OPEN && Date.now() - lastMsg > 15000) {
      try { ws.close() } catch { /* retry handles it */ }
    }
  }, 3000)

  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data)
      if (!msg.kind) return
      lastMsg = Date.now()
      if (msg.kind === 'flow') {
        wire.push({ t: Date.now(), b: Number(msg.flow?.vol) || 0 })
        if (wire.length > 4000) wire.splice(0, wire.length - 4000)
        if (msg.flow) msg.flow.ts = Number(msg.flow.ts) * 1000 // s -> ms (UI treats ts as epoch ms)
        if (flowBuf.length < 120) flowBuf.push(msg.flow) // cap runaway buffers
        if (!flushTimer) flushTimer = setTimeout(flushFlows, 350)
      } else if (msg.kind === 'stats') {
        bus.emit('stats', msg.stats)
      } else if (msg.kind === 'threat') {
        if (msg.threat) msg.threat.ts = Number(msg.threat.ts) * 1000 // s -> ms
        bus.emit(msg.kind, msg[msg.kind])
      } else if (msg.kind === 'flows' && Array.isArray(msg.flows)) {
        // initial WS snapshot — same s -> ms normalization as live flows
        for (const f of msg.flows) f.ts = Number(f.ts) * 1000
        bus.emit('flows', msg.flows)
      } else {
        bus.emit(msg.kind, msg[msg.kind])
      }
    } catch {
      /* ignore malformed */
    }
  }

  ws.onclose = () => {
    setConnected(false)
    clearInterval(flushIv)
    clearInterval(watchdog)
    if (flushTimer) { clearTimeout(flushTimer); flushTimer = null }
    flowBuf = []
    wire.length = 0
    bus.emit('rate', { fps: 0, kbps: 0 }) // unstick the rate card immediately
    scheduleRetry()
  }
  ws.onerror = () => ws?.close()
}

function scheduleRetry() {
  if (closed || retryTimer) return
  retryTimer = setTimeout(() => {
    retryTimer = null
    connect()
  }, 3000)
}

export function disconnect() {
  closed = true
  ws?.close()
  ws = null
  if (retryTimer) clearTimeout(retryTimer)
}
