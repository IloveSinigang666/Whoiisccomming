import { useEffect, useState } from 'react'
import { fetchWan } from '../lib/api'
import { bus } from '../lib/bus'
import type { MapView, MapMode } from '../lib/types'

interface Props {
  view: MapView
  mode: MapMode
  onView: (v: MapView) => void
  onMode: (m: MapMode) => void
  quarantine: boolean
  onQuarantine: () => void
  onReplay: () => void
}

export default function TopBar({ view, mode, onView, onMode, quarantine, onQuarantine, onReplay }: Props) {
  const [clock, setClock] = useState(new Date().toLocaleTimeString())
  const [connected, setConnected] = useState(true)
  const [wan, setWan] = useState<{ ip: string; mode: string } | null>(null)

  useEffect(() => {
    const offConn = bus.on<{ connected: boolean }>('conn', ({ connected }: { connected: boolean }) => setConnected(connected))
    const t = setInterval(() => setClock(new Date().toLocaleTimeString()), 1000)
    const load = () => fetchWan().then(setWan)
    load()
    const iv = setInterval(load, 60_000)
    return () => { clearInterval(t); clearInterval(iv); offConn() }
  }, [])

  return (
    <header id="topbar" className="glass-strong panel">
      <span style={{ fontWeight: 700, fontSize: 15, color: '#fafafa' }}>Who is comming</span>
      <span style={{ fontSize: 11, color: '#52525b' }}>NETWORK MONITOR</span>
      <span title={connected ? 'live feed' : 'disconnected'} style={{ width: 8, height: 8, borderRadius: '50%', display: 'inline-block', background: connected ? '#10b981' : '#ef4444' }} />

      <div className="seg" style={{ marginLeft: 18, flex: '0 0 auto' }} title="Which map region to watch">
        <button className={view === 'global' ? 'on' : ''} onClick={() => onView('global')}>Global</button>
        <button className={view === 'mynet' ? 'on' : ''} onClick={() => onView('mynet')}>My Network</button>
      </div>

      <div className="seg" style={{ flex: '0 0 auto' }}>
        <button className={mode === 'arcs' ? 'on' : ''} onClick={() => onMode('arcs')}>Arcs</button>
        <button className={mode === 'lines' ? 'on' : ''} onClick={() => onMode('lines')}>Lines</button>
      </div>

      <div style={{ flex: 1 }} />

      <span className="mono" style={{ fontSize: 12, color: '#71717a' }} title={wan?.mode}>
        WAN <span style={{ color: '#d4d4d8' }}>{wan?.ip || 'detecting…'}</span>
      </span>

      <button
        className={quarantine ? 'abtn danger' : 'abtn'}
        style={{ fontWeight: 700 }}
        title="Quarantine: drop all NEW inbound connections kernel-side (XDP)"
        onClick={onQuarantine}>
        {quarantine ? 'QUARANTINE ON' : 'Quarantine'}
      </button>
      <button className="abtn" title="Replay stored traffic on the map" onClick={onReplay}>
        Replay
      </button>

      <span className="mono" style={{ fontSize: 12, color: '#71717a' }}>{clock}</span>
    </header>
  )
}