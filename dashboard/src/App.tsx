import { useEffect, useState } from 'react'
import { connect, disconnect } from './lib/socket'
import { bus } from './lib/bus'
import { fetchDevices, fetchServerRegistry, fetchSystem, setQuarantine } from './lib/api'
import { saveLastView, loadLastView } from './lib/savedview'
import { getPrefs } from './lib/settings'
import { useKeyboardShortcuts } from './hooks/useKeyboardShortcuts'
import MapCanvas from './components/MapCanvas'
import TopBar from './components/TopBar'
import Sidebar, { type AppView } from './components/Sidebar'
import StatsRow from './components/StatsRow'
import RightPanel from './components/RightPanel'
import ReportsView from './components/ReportsView'
import LiveTrafficView from './components/LiveTrafficView'
import DevicesView from './components/DevicesView'
import ThreatsView from './components/ThreatsView'
import ServersView from './components/ServersView'
import OverviewView from './components/OverviewView'
import SettingsView from './components/SettingsView'
import WatchlistView from './components/WatchlistView'
import IpDetailDrawer from './components/IpDetailDrawer'
import CommandPalette from './components/CommandPalette'
import ReplayBar from './components/ReplayBar'
import type { MapView, MapMode } from './lib/types'

export default function App() {
  const [view, setView] = useState<MapView>('global')
  const [mode, setMode] = useState<MapMode>('arcs')
  const [appView, setAppView] = useState<AppView>(() => (loadLastView() as AppView) || 'live')
  const [threatCount, setThreatCount] = useState(0)
  const [devicesCount, setDevicesCount] = useState(0)
  const [serversCount, setServersCount] = useState(0)
  const [quarantine, setQuarantineState] = useState(false)
  const [replayOpen, setReplayOpen] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [drawerIp, setDrawerIp] = useState<string | null>(null)
  const [system, setSystem] = useState<{ cpu: string; mem: string; online: boolean; lastSeenAge?: number } | null>(null)

  // save last view on change
  useEffect(() => { saveLastView(appView) }, [appView])

  // R7: open IP drawer from external triggers
  useEffect(() => {
    const off = bus.on<{ ip: string }>('openDrawer', (d: { ip: string }) => setDrawerIp(d.ip))
    return off
  }, [])

  // "show on map" buttons: leave the overlay so the pinned location is visible
  useEffect(() => {
    const off = bus.on<{ lat: number; lon: number }>('mapPin', () => setAppView('live'))
    return off
  }, [])

  // desktop notifications on critical threats (user opt-in via Settings)
  useEffect(() => {
    const off = bus.on<{ kind: string; severity: string; src: string; desc: string }>('threat', (t) => {
      if (t.severity !== 'critical') return
      if (!getPrefs().notifications) return
      try {
        if (typeof Notification === 'undefined') return
        if (Notification.permission === 'granted') {
          new Notification('Who is comming — ' + t.kind, {
            body: `${t.desc}\nsource: ${t.src}`,
            tag: 'wic-' + t.src,
          })
        }
      } catch { /* notifications unavailable */ }
    })
    return off
  }, [])

  // connection + firewall sync
  useEffect(() => {
    const offFw = bus.on<{ firewall: { quarantine?: boolean } }>('firewall', (d: { firewall: { quarantine?: boolean } }) => {
      if (d.firewall && typeof d.firewall.quarantine === 'boolean') setQuarantineState(d.firewall.quarantine)
    })
    connect()
    return () => { offFw(); disconnect() }
  }, [])

  // system + devices + servers counts
  useEffect(() => {
    const load = async () => {
      const s = await fetchSystem()
      if (s?.online) setSystem({ cpu: `${s.cpuPercent}%`, mem: `${s.memPercent}%`, online: true })
      else if (s) setSystem({ cpu: `${s.cpuPercent}%`, mem: `${s.memPercent}%`, online: false, lastSeenAge: s.lastSeenAge ?? 0 })
      else setSystem(null)
      const d = await fetchDevices()
      setDevicesCount(d?.length ?? 0)
      const sv = await fetchServerRegistry()
      setServersCount(sv?.length ?? 0)
    }
    load()
    const iv = setInterval(load, 5000)
    return () => clearInterval(iv)
  }, [])

  // R8 keyboard shortcuts
  useKeyboardShortcuts(
    (v: string) => setAppView(v as AppView),
    () => { setQuarantineState(!quarantine); setQuarantine(!quarantine) },
    () => setReplayOpen(o => !o),
    () => { setAppView('live'); setView('global') },
    () => { setAppView('live'); setView('mynet') },
    true,
  )

  // R13 quarantine toggle
  const toggleQuarantine = async () => {
    const next = !quarantine
    setQuarantineState(next)
    await setQuarantine(next)
  }

  const closeOverlays = () => setAppView('live')

  return (
    <>
      <MapCanvas view={view} mode={mode} />
      <div id="app">
        <TopBar view={view} mode={mode} onView={setView} onMode={setMode}
                quarantine={quarantine} onQuarantine={toggleQuarantine} onReplay={() => setReplayOpen(o => !o)} />
        <Sidebar view={view} onView={setView} appView={appView} onAppView={setAppView}
                 threatCount={threatCount} devicesCount={devicesCount} serversCount={serversCount} system={system} />
        <section style={{ gridRow: 2, gridColumn: 2, display: 'flex', flexDirection: 'column', gap: 12, minHeight: 0, pointerEvents: 'none' }}>
          <StatsRow />
          <div style={{ flex: 1, pointerEvents: 'none' }} />
          <div className="glass" style={{ pointerEvents: 'auto', borderRadius: 12, padding: '10px 14px', alignSelf: 'flex-start' }}>
            <div style={{ display: 'flex', gap: 14, fontSize: 11, color: '#a1a1aa' }}>
              <span><span className="mk" style={{ display: 'inline-block', background: '#d4d4d8', width: 8, height: 8, verticalAlign: 'middle' }} /> Normal</span>
              <span><span className="mk" style={{ display: 'inline-block', background: '#eab308', width: 8, height: 8, verticalAlign: 'middle' }} /> Suspicious</span>
              <span><span className="mk" style={{ display: 'inline-block', background: '#ef4444', width: 8, height: 8, verticalAlign: 'middle' }} /> Attack</span>
              <span><span className="mk" style={{ display: 'inline-block', background: '#10b981', width: 8, height: 8, verticalAlign: 'middle' }} /> You</span>
              <span style={{ color: '#52525b' }}>· anycast: tables only</span>
              <span style={{ color: '#52525b' }}>· <span style={{ borderTop: '1px dashed #a1a1aa', paddingBottom: 1 }}>dashed</span> = geo approximate · stub = measured reach (RTT)</span>
            </div>
          </div>
        </section>
        <RightPanel view={view} devicesCount={devicesCount} />
      </div>

      {appView === 'reports' && <ReportsView onClose={closeOverlays} />}
      {appView === 'traffic' && <LiveTrafficView onClose={closeOverlays} />}
      {appView === 'devices' && <DevicesView onClose={closeOverlays} />}
      {appView === 'threats' && <ThreatsView onClose={closeOverlays} />}
      {appView === 'settings' && <SettingsView onClose={closeOverlays} />}
      {appView === 'servers' && <ServersView onClose={closeOverlays} />}
      {appView === 'overview' && <OverviewView onClose={closeOverlays} onNavigate={(v: string) => setAppView(v as AppView)} />}
      {appView === 'watchlist' && <WatchlistView onClose={closeOverlays} />}
      {replayOpen && <ReplayBar onClose={() => setReplayOpen(false)} />}
      {paletteOpen && (
        <CommandPalette
          onClose={() => setPaletteOpen(false)}
          onNavigate={(v: string) => {
            if (v === 'map-global') { setAppView('live'); setView('global') }
            else if (v === 'map-mynet') { setAppView('live'); setView('mynet') }
            else setAppView(v as AppView)
          }}
        />
      )}
      {drawerIp && <IpDetailDrawer ip={drawerIp} onClose={() => setDrawerIp(null)} />}

      <div id="toast" />
    </>
  )
}
