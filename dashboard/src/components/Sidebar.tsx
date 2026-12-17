import { useEffect, useRef, useState } from 'react'
import { bus } from '../lib/bus'
import type { MapView } from '../lib/types'

export type AppView = 'live' | 'reports' | 'traffic' | 'devices' | 'threats' | 'settings' | 'servers' | 'overview' | 'watchlist'

interface Props {
  view: MapView
  onView: (v: MapView) => void
  appView: AppView
  onAppView: (v: AppView) => void
  threatCount: number
  devicesCount: number
  serversCount: number
  system: { cpu: string; mem: string; online: boolean; lastSeenAge?: number } | null
}

export default function Sidebar({ view, onView, appView, onAppView, threatCount, devicesCount, serversCount, system }: Props) {
  const closeAnd = (v: AppView) => () => onAppView(v)
  const isOverlay = (v: AppView) => appView === v

  // live wire-rate readout (moved here from the map corner badge)
  const [rate, setRate] = useState<{ fps: number; kbps: number } | null>(null)
  useEffect(() => bus.on<{ fps: number; kbps: number }>('rate', setRate), [])
  const r = rate ?? { fps: 0, kbps: 0 }
  // VOLUME-FIRST tiers (events/sec is display info only — with two sensors
  // exporting per-window rows, background chatter alone exceeds 12 events/s,
  // which flagged BURST at ~10 KB/s)
  const mb = r.kbps / 1024
  const burst = r.kbps >= 1024 // 1 MB/s
  const elev = r.kbps >= 256
  const norm = r.kbps >= 8
  const rcol = burst ? '#ef4444' : elev ? '#eab308' : norm ? '#d4d4d8' : '#52525b'
  const rlabel = burst ? 'BURST' : elev ? 'ELEVATED' : norm ? 'NORMAL' : 'IDLE'
  const rvol = mb >= 1 ? mb.toFixed(1) + ' MB/s' : Math.round(r.kbps) + ' KB/s'

  // sparkline history: last 60 rate samples (~21s at 350ms flush)
  const histRef = useRef<number[]>([])
  const [, tick] = useState(0)
  useEffect(() => {
    const off = bus.on<{ fps: number; kbps: number }>('rate', (x) => {
      const h = histRef.current
      h.push(x.kbps)
      if (h.length > 60) h.shift()
    })
    const iv = setInterval(() => tick(n => n + 1), 400) // redraw ~2.5/s
    return () => { off(); clearInterval(iv) }
  }, [])
  const hist = histRef.current
  const spark = hist.length >= 2 ? hist : [0, 0]
  const smax = Math.max(8, ...spark)

  // sensor aging: how long since the last collector heartbeat
  const ageLabel = (s: number) => s < 60 ? `${s}s ago` : s < 3600 ? `${Math.floor(s / 60)}m ago` : `${Math.floor(s / 3600)}h ago`
  const staleAge = system && !system.online && (system.lastSeenAge ?? 0) > 0

  return (
    <aside className="glass panel" style={{ gridRow: 2 }}>
      <div style={{ padding: '16px 12px 4px' }}>
        <div className="nav-label" style={{ paddingTop: 0 }}>Real-time maps</div>
        <button className={`nav-item ${appView === 'live' && view === 'global' ? 'active' : ''}`}
                onClick={() => { onAppView('live'); onView('global') }}>
          <span>🌍</span><span>Global Traffic</span>
        </button>
        <button className={`nav-item ${appView === 'live' && view === 'mynet' ? 'active' : ''}`}
                onClick={() => { onAppView('live'); onView('mynet') }}>
          <span>🖧</span><span>My Network</span>
        </button>
      </div>

      <div style={{ margin: '8px 12px', padding: '10px 12px', borderRadius: 10, background: 'rgba(255,255,255,0.04)', border: '1px solid rgba(255,255,255,0.05)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 10, color: '#71717a', letterSpacing: '.08em', fontWeight: 600 }}>
          <span>TRAFFIC RATE</span>
          <span className="mono" style={{ color: rcol }}>{rlabel}</span>
        </div>
        <div className="mono" style={{ fontSize: 15, fontWeight: 700, color: rcol, marginTop: 3 }}>
          {rvol}
          <span style={{ fontSize: 10, color: '#71717a', fontWeight: 600 }}>  ·  {r.fps.toFixed(1)}/s</span>
        </div>
        <svg width="100%" height="26" viewBox="0 0 216 26" preserveAspectRatio="none" style={{ display: 'block', marginTop: 5 }}>
          <polyline
            fill="none"
            stroke={rcol}
            strokeWidth="1.4"
            opacity="0.85"
            points={spark.map((v, i) => `${(i / (Math.max(1, spark.length - 1))) * 216},${24 - (v / smax) * 22}`).join(' ')}
          />
        </svg>
      </div>

      <div className="nav-label">Monitoring</div>
      <div className={`nav-item ${isOverlay('overview') ? 'active' : ''}`} onClick={closeAnd('overview')}>
        <span>📋</span><span>Overview</span>
      </div>
      <div className={`nav-item ${isOverlay('traffic') ? 'active' : ''}`} onClick={closeAnd('traffic')}>
        <span>⚡</span><span>Live Traffic</span>
      </div>
      <div className={`nav-item ${isOverlay('devices') ? 'active' : ''}`} onClick={closeAnd('devices')}>
        <span>🖥️</span><span>Devices</span>
        <span className="badge b-normal" style={{ marginLeft: 'auto' }}>{devicesCount}</span>
      </div>

      <div className="nav-label">Security</div>
      <div className={`nav-item ${isOverlay('threats') ? 'active' : ''}`} onClick={closeAnd('threats')}>
        <span>⚠️</span><span>Threats</span>
        <span className="badge b-attack" style={{ marginLeft: 'auto' }}>{threatCount}</span>
      </div>
      <div className={`nav-item ${isOverlay('reports') ? 'active' : ''}`} onClick={closeAnd('reports')}>
        <span>📊</span><span>Reports</span>
      </div>

      <div className="nav-label">Servers</div>
      <div className={`nav-item ${isOverlay('servers') ? 'active' : ''}`} onClick={closeAnd('servers')}>
        <span>🖧</span><span>Servers & IP Intel</span>
        <span className="badge b-normal" style={{ marginLeft: 'auto' }}>{serversCount}</span>
      </div>

      <div className="nav-label">Config</div>
      <div className={`nav-item ${isOverlay('settings') ? 'active' : ''}`} onClick={closeAnd('settings')}>
        <span>⚙️</span><span>Settings</span>
      </div>

      <div style={{ flex: 1 }} />

      <div style={{ margin: 12, padding: 12, borderRadius: 10, background: 'rgba(255,255,255,0.04)', border: '1px solid rgba(255,255,255,0.05)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: '#71717a', marginBottom: 8 }}>
          <span>System</span>
          {system?.online
            ? <span style={{ color: '#10b981' }}>● Live</span>
            : <span style={{ color: '#52525b' }}>collector off</span>}
        </div>
        {!system?.online && staleAge && (
          <div style={{ fontSize: 10, color: '#71717a', marginBottom: 6 }}>
            last heartbeat {ageLabel(system!.lastSeenAge!)}
          </div>
        )}
        {system?.online ? (
          <>
            <div style={{ fontSize: 10, color: '#52525b', display: 'flex', justifyContent: 'space-between' }}>
              <span>CPU</span><span style={{ color: '#a1a1aa' }}>{system.cpu}</span>
            </div>
            <div style={{ height: 3, background: 'rgba(255,255,255,0.08)', borderRadius: 2, margin: '4px 0 8px' }}>
              <div style={{ width: system.cpu, height: '100%', background: '#71717a', borderRadius: 2 }} />
            </div>
            <div style={{ fontSize: 10, color: '#52525b', display: 'flex', justifyContent: 'space-between' }}>
              <span>MEM</span><span style={{ color: '#a1a1aa' }}>{system.mem}</span>
            </div>
            <div style={{ height: 3, background: 'rgba(255,255,255,0.08)', borderRadius: 2, marginTop: 4 }}>
              <div style={{ width: system.mem, height: '100%', background: '#71717a', borderRadius: 2 }} />
            </div>
          </>
        ) : (
          <div style={{ fontSize: 10, color: '#52525b' }}>
            Run <span className="mono">agent-windows\netscope-collector.exe</span> as admin for real CPU/MEM.
          </div>
        )}
      </div>
    </aside>
  )
}
