import { useEffect, useMemo, useRef, useState } from 'react'
import { bus } from '../lib/bus'
import { countryFlag } from '../lib/geo'
import { portMeta } from '../lib/ports'
import { useHostnames } from '../lib/hostnames'
import { downloadCSV, stamp } from '../lib/csv'
import { CopyIp } from './ipactions'
import type { FlowEvent } from '../lib/types'

interface Props {
  onClose: () => void
}

type TypeFilter = 'all' | 'normal' | 'susp' | 'attack'
type Mode = 'flows' | 'sessions' | 'log'

interface Session {
  remote: string
  inB: number
  outB: number
  exchanges: number
  ports: number[]
  first: number
  last: number
  srcCountry: string
  worst: string
}

export default function LiveTrafficView({ onClose }: Props) {
  const [flows, setFlows] = useState<FlowEvent[]>([])
  const [query, setQuery] = useState('')
  const [type, setType] = useState<TypeFilter>('all')
  const [mode, setMode] = useState<Mode>('flows')
  const [paused, setPaused] = useState(false)
  const pausedRef = useRef(paused)
  pausedRef.current = paused

  useEffect(() => {
    return bus.on<FlowEvent[]>('flows', (batch) => {
      if (pausedRef.current) return
      setFlows(prev => [...batch.slice().reverse(), ...prev].slice(0, 200))
    })
  }, [])

  // sessions: group one-way flows into src↔dst conversations
  const sessions = useMemo(() => {
    const map = new Map<string, Session>()
    for (const f of flows) {
      const s = map.get(f.src) ?? {
        remote: f.src, inB: 0, outB: 0, exchanges: 0,
        ports: [], first: f.ts, last: f.ts, srcCountry: f.srcCountry, worst: 'normal',
      }
      if (f.dir === 'out') s.outB += f.vol
      else s.inB += f.vol
      s.exchanges++
      if (!s.ports.includes(f.port)) s.ports.push(f.port)
      s.first = Math.min(s.first, f.ts)
      s.last = Math.max(s.last, f.ts)
      const rank = { attack: 2, susp: 1, normal: 0 } as const
      if (rank[f.type] > rank[s.worst as keyof typeof rank]) s.worst = f.type
      map.set(f.src, s)
    }
    return [...map.values()].sort((a, b) => (b.inB + b.outB) - (a.inB + a.outB))
  }, [flows])

  const filteredFlows = useMemo(() => {
    const q = query.trim().toLowerCase()
    return flows.filter(f => {
      if (type !== 'all' && f.type !== type) return false
      if (!q) return true
      return f.src.includes(q) || String(f.port).includes(q)
    })
  }, [flows, query, type])

  const filteredSessions = useMemo(() => {
    const q = query.trim().toLowerCase()
    return sessions.filter(s => {
      if (type !== 'all' && s.worst !== type) return false
      if (!q) return true
      return s.remote.includes(q) || s.ports.some(p => String(p).includes(q))
    })
  }, [sessions, query, type])

  // PTR names for the visible rows (batched, cached)
  const visibleIps = useMemo(
    () => [...new Set((mode === 'sessions' ? filteredSessions.map(s => s.remote) : filteredFlows.slice(0, 40).map(f => f.src)))],
    [mode, filteredFlows, filteredSessions],
  )
  const names = useHostnames(visibleIps)

  const exportCsv = () => {
    if (mode === 'sessions') {
      downloadCSV(`whoiscomming-sessions-${stamp()}.csv`, [
        ['remote', 'hostname', 'country', 'in_bytes', 'out_bytes', 'exchanges', 'ports', 'first_seen', 'worst'],
        ...filteredSessions.map(s => [
          s.remote, names[s.remote] ?? '', s.srcCountry, s.inB, s.outB, s.exchanges,
          s.ports.join('|'), new Date(s.first).toISOString(), s.worst,
        ]),
      ])
    } else {
      downloadCSV(`whoiscomming-flows-${stamp()}.csv`, [
        ['time_utc', 'dir', 'remote_ip', 'hostname', 'country', 'port', 'bytes', 'proto', 'process', 'source', 'type'],
        ...filteredFlows.map(f => [
          new Date(f.ts).toISOString(), f.dir ?? 'in', f.src, names[f.src] ?? '', f.srcCountry,
          f.port, f.vol, f.proto ?? 'tcp', f.proc ?? '', f.source ?? '', f.type,
        ]),
      ])
    }
  }

  return (
    <div className="center-overlay fadein">
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '12px 16px', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
        <span style={{ fontSize: 15, fontWeight: 700, color: '#fafafa' }}>Live Traffic</span>
        <span style={{ fontSize: 11, color: '#52525b' }}>
          {mode === 'flows' ? `${filteredFlows.length} FLOWS` : `${filteredSessions.length} SESSIONS`}
        </span>

        <div className="seg" style={{ marginLeft: 10, flex: '0 0 auto' }}>
          <button className={mode === 'flows' ? 'on' : ''} onClick={() => setMode('flows')}>Flows</button>
          <button className={mode === 'sessions' ? 'on' : ''} onClick={() => setMode('sessions')}>Sessions</button>
          <button className={mode === 'log' ? 'on' : ''} onClick={() => setMode('log')}>Log</button>
        </div>

        <div style={{ flex: 1, maxWidth: 240, marginLeft: 8 }}>
          <input className="flow-search" placeholder="Search IP or port…" value={query}
                 onChange={e => setQuery(e.target.value)} />
        </div>
        <div className="seg" style={{ flex: '0 0 auto' }}>
          {(['all', 'normal', 'susp', 'attack'] as const).map(t => (
            <button key={t} className={type === t ? 'on' : ''} onClick={() => setType(t)}>{t}</button>
          ))}
        </div>
        <button className={`abtn ${paused ? 'ok' : ''}`} onClick={() => setPaused(p => !p)}>
          {paused ? '▶ Resume' : '⏸ Pause'}
        </button>
        <button className="abtn" onClick={exportCsv} title="Download the visible rows as CSV">⬇ CSV</button>
        <div style={{ flex: 1 }} />
        <button className="abtn" onClick={onClose}>✕ Close</button>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', minHeight: 0 }}>
        {mode === 'flows' ? (
          <table>
            <thead>
              <tr>
                <th>Time</th><th>Dir</th><th>Remote</th><th>Host</th><th>Origin</th><th>Port</th><th>Volume</th><th>Stream</th><th>Status</th>
              </tr>
            </thead>
            <tbody>
              {filteredFlows.map(f => {
                const m = portMeta(f.port)
                return (
                  <tr key={f.id} className="fadein">
                    <td className="mono" style={{ color: '#71717a' }}>{new Date(f.ts).toLocaleTimeString()}</td>
                    <td>
                      <span title={f.dir === 'out' ? 'Outbound — your host sending' : 'Inbound — coming to you'}
                            style={{ fontSize: 12, fontWeight: 700, color: f.dir === 'out' ? '#34d399' : '#94a3b8' }}>
                        {f.dir === 'out' ? '← out' : '→ in'}
                      </span>
                    </td>
                    <td className="mono">
                      {f.src}<CopyIp ip={f.src} />
                      {f.proc && <span title={`process: ${f.proc}`} style={{ display: 'block', fontSize: 10.5, color: '#a1a1aa' }}>{f.proc}</span>}
                    </td>
                    <td style={{ fontSize: 11, color: '#a1a1aa', maxWidth: 150, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                        title={f.domain || names[f.src] || ''}>
                      {f.domain || names[f.src] || '—'}
                    </td>
                    <td>{countryFlag(f.srcCountry)} {f.srcCountry}</td>
                    <td>
                      <span className="mono" style={{ color: '#a1a1aa' }} title={m.risk ? `${m.name} — ${m.risk}` : m.name}>
                        {m.name}{m.risk ? ' ⚠' : ''}
                      </span>
                    </td>
                    <td className="mono" style={{ color: '#71717a' }}>{(f.vol / 1024).toFixed(1)} KB</td>
                    <td className="mono" style={{ color: '#52525b' }}>{f.source ?? '—'}</td>
                    <td>
                      {f.type === 'attack' ? <span className="badge b-attack">attack</span>
                        : f.type === 'susp' ? <span className="badge b-susp">susp</span>
                        : <span className="badge b-normal">ok</span>}
                    </td>
                  </tr>
                )
              })}
              {filteredFlows.length === 0 && (
                <tr><td colSpan={9}><div className="act-empty">No flows match.</div></td></tr>
              )}
            </tbody>
          </table>
        ) : mode === 'log' ? (
          <div style={{ padding: 12, fontFamily: 'ui-monospace, Consolas, monospace', fontSize: 11.5, lineHeight: 1.7 }}>
            {filteredFlows.length === 0 && <div className="act-empty">Log empty.</div>}
            {filteredFlows.slice().reverse().map(f => (
              <div key={f.id} style={{ color: f.type === 'attack' ? '#f87171' : f.type === 'susp' ? '#fbbf24' : '#71717a' }}>
                <span style={{ color: '#52525b' }}>{new Date(f.ts).toLocaleTimeString()}</span>
                {' '}
                <span style={{ color: f.dir === 'out' ? '#34d399' : '#94a3b8' }}>{f.dir === 'out' ? 'OUT' : 'IN '}</span>
                {' '}
                <span style={{ color: '#a1a1aa' }}>{f.src}:{f.srcPort || '?'} {'>'} :{f.port} proto={f.proto ?? 'tcp'} vol={'{'}{f.vol}B{'}'} src={f.source ?? '-'} [{f.type}]</span>
              </div>
            ))}
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Remote</th><th>Host</th><th>Origin</th><th>In ↓</th><th>Out ↑</th><th>Exchanges</th><th>Ports</th><th>First seen</th><th>Worst</th>
              </tr>
            </thead>
            <tbody>
              {filteredSessions.map(s => (
                <tr key={s.remote} className="fadein">
                  <td className="mono">{s.remote}</td>
                  <td style={{ fontSize: 11, color: '#a1a1aa', maxWidth: 150, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                      title={names[s.remote] ?? ''}>
                    {names[s.remote] ?? '—'}
                  </td>
                  <td>{countryFlag(s.srcCountry)} {s.srcCountry}</td>
                  <td className="mono" style={{ color: '#94a3b8' }}>{(s.inB / 1024).toFixed(1)} KB</td>
                  <td className="mono" style={{ color: '#34d399' }}>{(s.outB / 1024).toFixed(1)} KB</td>
                  <td className="mono" style={{ color: '#71717a' }}>{s.exchanges}</td>
                  <td>
                    <span style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                      {s.ports.slice(0, 6).map(p => {
                        const m = portMeta(p)
                        return (
                          <span key={p} className="mono" style={{ fontSize: 10.5, color: '#a1a1aa' }}
                                title={m.risk ? `${m.name} — ${m.risk}` : m.name}>
                            {p}{m.risk ? '⚠' : ''}
                          </span>
                        )
                      })}
                      {s.ports.length > 6 && <span style={{ fontSize: 10, color: '#52525b' }}>+{s.ports.length - 6}</span>}
                    </span>
                  </td>
                  <td className="mono" style={{ color: '#71717a' }}>{new Date(s.first).toLocaleTimeString()}</td>
                  <td>
                    {s.worst === 'attack' ? <span className="badge b-attack">attack</span>
                      : s.worst === 'susp' ? <span className="badge b-susp">susp</span>
                      : <span className="badge b-normal">ok</span>}
                  </td>
                </tr>
              ))}
              {filteredSessions.length === 0 && (
                <tr><td colSpan={9}><div className="act-empty">No sessions match.</div></td></tr>
              )}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
