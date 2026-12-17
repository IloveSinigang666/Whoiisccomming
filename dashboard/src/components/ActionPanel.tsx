import { useEffect, useRef, useState } from 'react'
import { bus } from '../lib/bus'
import { PORTS, countryFlag, countryName } from '../lib/geo'
import { firewallAction, type FirewallAction } from '../lib/api'
import type { ActionEntry, FlowEvent, ThreatEvent } from '../lib/types'

const STATUS_LABEL: Record<string, string> = {
  watching: '👁 watching',
  blocked: '⛔ blocked IP',
  blocked24: '⛔ blocked /24',
  ratelimit: '⏳ rate-limited',
  allowed: '✅ whitelisted',
}

function toast(msg: string) {
  const t = document.getElementById('toast')
  if (!t) return
  t.textContent = msg
  t.classList.add('show')
  clearTimeout((t as any)._h)
  ;(t as any)._h = setTimeout(() => t.classList.remove('show'), 2200)
}

/** PROPOSAL ONLY — never auto-blocks. Fires when ONE source produced
 *  >=3 critical threats inside 10 minutes; the user confirms the 30m block. */
interface Proposal {
  ip: string
  count: number
  ts: number
}

/** Firewall tab body — suspicious/attack sources with enforcement buttons. */
export default function ActionPanel({ enabled }: { enabled: boolean }) {
  const [entries, setEntries] = useState<Map<string, ActionEntry>>(new Map())
  const entriesRef = useRef(entries)
  entriesRef.current = entries
  const [proposal, setProposal] = useState<Proposal | null>(null)
  const proposedRef = useRef(new Map<string, number>()) // ip -> ts proposed/acted

  useEffect(() => {
    // batch: accumulate in a mutable map, flush to state every 500ms
    const pending = new Map<string, ActionEntry>()
    let dirty = false
    const flush = setInterval(() => {
      if (!dirty) return
      dirty = false
      setEntries(new Map(pending))
    }, 500)

    // critical-threat ring for the quarantine proposal (10 min window, per src)
    const crit: { ip: string; t: number }[] = []
    const offT = bus.on<ThreatEvent>('threat', (t) => {
      if (t.severity !== 'critical') return
      const now = Date.now()
      crit.push({ ip: t.src, t: now })
      while (crit.length && now - crit[0].t > 600000) crit.shift()
      const fromSrc = crit.filter(c => c.ip === t.src).length
      const acted = proposedRef.current.get(t.src) ?? 0
      if (fromSrc >= 3 && now - acted > 600000) {
        proposedRef.current.set(t.src, now)
        setProposal({ ip: t.src, count: fromSrc, ts: now })
      }
    })

    const off = bus.on<FlowEvent[]>('flows', (batch) => {
      for (const f of batch) {
        if (f.type === 'normal') continue
        const e = pending.get(f.src)
        if (e) {
          e.attacks++
          if (f.type === 'attack') e.type = 'attack'
        } else {
          pending.set(f.src, {
            ip: f.src, type: f.type, port: f.port, country: f.srcCountry,
            attacks: 1, status: 'watching', firstSeen: Date.now(),
          })
          if (pending.size > 12) {
            const firstKey = pending.keys().next().value
            if (firstKey) pending.delete(firstKey)
          }
        }
        dirty = true
      }
    })
    return () => { off(); offT(); clearInterval(flush) }
  }, [])

  const doAction = async (ip: string, action: FirewallAction, ttl = 0) => {
    const next = new Map(entriesRef.current)
    const e = next.get(ip)
    if (!e) return
    const statusMap: Record<FirewallAction, ActionEntry['status']> = {
      block: 'blocked',
      block24: 'blocked24',
      ratelimit: 'ratelimit',
      allow: 'allowed',
    }
    e.status = statusMap[action]
    setEntries(next)

    const ok = await firewallAction(action, ip, ttl)
    const labels: Record<FirewallAction, string> = {
      block: ttl ? `⛔ Blocked ${ip} for ${ttl}m (auto-expires)` : `⛔ Blocked ${ip}`,
      block24: `⛔ Blocked subnet ${ip.split('.').slice(0, 3).join('.')}.0/24`,
      ratelimit: `⏳ Rate-limited ${ip} (100 req/min)`,
      allow: `✅ ${countryFlag(e.country)} ${ip} whitelisted`,
    }
    toast(ok ? labels[action] : labels[action] + ' (local only)')
  }

  const acceptProposal = async () => {
    if (!proposal) return
    const ip = proposal.ip
    setProposal(null)
    // make sure the entry exists in the list so the status renders
    const next = new Map(entriesRef.current)
    if (!next.has(ip)) {
      next.set(ip, { ip, type: 'attack', port: 0, country: '', attacks: proposal.count, status: 'blocked', firstSeen: Date.now() })
    } else {
      next.get(ip)!.status = 'blocked'
    }
    setEntries(next)
    const ok = await firewallAction('block', ip, 30)
    toast(ok ? `⛔ Auto-quarantine: blocked ${ip} for 30m` : `Auto-quarantine ${ip} failed (local only)`)
  }

  const list = [...entries.values()].sort((a, b) => b.firstSeen - a.firstSeen)
  const active = list.filter(e => e.status === 'watching').length

  if (!enabled) {
    return (
      <div style={{ padding: 16 }}>
        {proposal && (
          <div className="act-item attack" style={{ marginBottom: 10 }}>
            <div className="row1"><span>🛡 Quarantine proposal</span></div>
            <div className="meta">{proposal.ip} — {proposal.count} critical events/10min</div>
            <div className="btns">
              <button className="abtn danger" onClick={acceptProposal}>Block 30m</button>
              <button className="abtn" onClick={() => setProposal(null)}>Dismiss</button>
            </div>
          </div>
        )}
        <div className="act-empty" style={{ padding: 20 }}>
          🔒 Firewall controls are available in <b>My Network</b> view.<br />
          <span style={{ fontSize: 10.5 }}>Switch to 🖧 My Network to manage blocks.</span>
        </div>
      </div>
    )
  }

  return (
    <div style={{ padding: 12, overflowY: 'auto', height: '100%' }}>
      {proposal && (
        <div className="act-item attack fadein" style={{ marginBottom: 10 }}>
          <div className="row1">
            <span>🛡 Quarantine proposal</span>
            <span style={{ marginLeft: 'auto', fontSize: 10, color: '#52525b' }}>confirm only</span>
          </div>
          <div className="meta">
            {proposal.ip} produced {proposal.count} critical threats in 10 minutes.
          </div>
          <div className="btns">
            <button className="abtn danger" onClick={acceptProposal}>⛔ Block 30m</button>
            <button className="abtn" onClick={() => setProposal(null)}>Dismiss</button>
          </div>
        </div>
      )}
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
        <span className={`badge ${active > 3 ? 'b-attack' : active > 0 ? 'b-susp' : 'b-normal'}`}>{active} active</span>
        <span style={{ fontSize: 10.5, color: '#71717a' }}>blocks reach the kernel (XDP)</span>
      </div>
      {list.length === 0 && <div className="act-empty">No suspicious traffic yet — watching…</div>}
      {list.map(e => (
        <div key={e.ip} className={`act-item fadein ${e.type === 'attack' ? 'attack' : 'susp'}`}
             style={e.status === 'allowed' ? { opacity: 0.5 } : undefined}>
          <div className="row1">
            <span>{countryFlag(e.country)}</span>
            <span className="mono" style={{ color: '#d4d4d8', fontSize: 11 }}>{e.ip}</span>
            <span style={{ marginLeft: 'auto', fontSize: 10, color: '#52525b' }}>{countryName(e.country)}</span>
          </div>
          <div className="meta">
            Port {PORTS[e.port] ?? e.port} · {e.attacks} event{e.attacks > 1 ? 's' : ''} · since {new Date(e.firstSeen).toLocaleTimeString()}
          </div>
          {e.status === 'watching' ? (
            <div className="btns">
              <button className="abtn danger" onClick={() => doAction(e.ip, 'block', 30)}>Block 30m</button>
              <button className="abtn danger" onClick={() => doAction(e.ip, 'block24')}>Block /24</button>
              <button className="abtn danger" onClick={() => doAction(e.ip, 'block')}>Block IP</button>
              <button className="abtn" onClick={() => doAction(e.ip, 'ratelimit')}>Rate-limit</button>
              <button className="abtn ok" onClick={() => doAction(e.ip, 'allow')}>Whitelist</button>
            </div>
          ) : null}
          <div className="act-status">
            {STATUS_LABEL[e.status] ?? e.status} · {e.attacks} events
          </div>
        </div>
      ))}
    </div>
  )
}
