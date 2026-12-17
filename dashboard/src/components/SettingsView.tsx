import { useEffect, useRef, useState } from 'react'
import { fetchHealth, fetchStats, fetchSystem, fetchWan, fetchRetention, setRetention, setWan, setWanGeo } from '../lib/api'
import { getPrefs, setPrefs } from '../lib/settings'
import { getHomeOverride, setHomeOverride, requestPreciseHome } from '../lib/geo'
import type { RetentionInfo } from '../lib/api'

interface Props {
  onClose: () => void
}

interface Health {
  mode?: string
  ok?: boolean
}

function toast(msg: string) {
  const t = document.getElementById('toast')
  if (!t) return
  t.textContent = msg
  t.classList.add('show')
  clearTimeout((t as any)._h)
  ;(t as any)._h = setTimeout(() => t.classList.remove('show'), 2600)
}

export default function SettingsView({ onClose }: Props) {
  const [prefs, setPrefsState] = useState(getPrefs())
  const [system, setSystem] = useState<Awaited<ReturnType<typeof fetchSystem>>>(null)
  const [health, setHealth] = useState<Health | null>(null)
  const [stats, setStats] = useState<Awaited<ReturnType<typeof fetchStats>>>(null)
  const [wan, setWanState] = useState<{ ip: string; mode: string } | null>(null)
  const [wanInput, setWanInput] = useState('')
  const [homeLat, setHomeLat] = useState('')
  const [homeLon, setHomeLon] = useState('')
  const homePrefilled = useRef(false)
  const [saved, setSaved] = useState('')
  const [retention, setRetentionState] = useState<RetentionInfo | null>(null)

  useEffect(() => {
    const load = async () => {
      const [s, h, st, w] = await Promise.all([fetchSystem(), fetch(`${String((import.meta as any).env?.VITE_API_URL ?? 'http://localhost:8000')}/health`).then(r => r.json()).catch(() => null), fetchStats(), fetchWan()])
      setSystem(s)
      setHealth(h)
      setStats(st)
      if (w) {
        setWanState(w); setWanInput(w.ip ?? '')
        // prefill the home inputs once: manual override first, else the WAN geo
        if (!homePrefilled.current) {
          homePrefilled.current = true
          const ov = getHomeOverride()
          if (ov) {
            setHomeLat(ov[0].toFixed(4)); setHomeLon(ov[1].toFixed(4))
            void setWanGeo(ov[0], ov[1]) // keep the server-side vantage in sync after restarts
          }
          else if (w.lat != null && w.lon != null) { setHomeLat(w.lat.toFixed(4)); setHomeLon(w.lon.toFixed(4)) }
        }
      }
    }
    load()
    fetchRetention().then(setRetentionState)
    const iv = setInterval(load, 5_000)
    return () => clearInterval(iv)
  }, [])

  const sysOnline = system?.online

  return (
    <div className="glass-strong center-overlay fadein">
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '12px 16px', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
        <span style={{ fontSize: 15, fontWeight: 700, color: '#fafafa' }}>Settings</span>
        <span style={{ fontSize: 11, color: '#52525b' }}>STATUS & PREFERENCES</span>
        <div style={{ flex: 1 }} />
        <button className="abtn" onClick={onClose}>✕ Close</button>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: 16, minHeight: 0, display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
        {/* LEFT: pipeline status (all real) */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div className="glass" style={{ borderRadius: 12, padding: 14 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 10 }}>Pipeline status</div>
            <Row k="API" v={health?.ok ? '● online' : '○ offline'} good={!!health?.ok} />
            <Row k="Data mode" v={health?.mode ?? '—'} />
            <Row k="Flows buffered" v={String(stats?.activeFlows ?? 0)} />
            <Row k="Traffic (24h)" v={`${stats?.trafficGb ?? 0} GB`} />
            <Row k="Threats (24h)" v={String(stats?.threats ?? 0)} />
            <Row k="Countries seen" v={String(stats?.countries ?? 0)} />
          </div>

          <div className="glass" style={{ borderRadius: 12, padding: 14 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 10 }}>System collector (Windows)</div>
            {sysOnline ? (
              <>
                <Row k="Host" v={system!.hostname} />
                <Row k="CPU" v={`${system!.cpuPercent}%`} />
                <Row k="Memory" v={`${system!.memPercent}% of ${system!.memTotalGb} GB`} />
              </>
            ) : (
              <div className="act-empty" style={{ textAlign: 'left', padding: '6px 0' }}>
                Not connected — run <code style={{ color: '#a1a1aa' }}>agent-windows\netscope-collector.exe</code> as
                Administrator for real CPU/MEM, traffic and LAN devices.
              </div>
            )}
          </div>
        </div>

        {/* RIGHT: preferences */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div className="glass" style={{ borderRadius: 12, padding: 14 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 10 }}>Preferences</div>

            <label style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 12.5, color: '#d4d4d8', cursor: 'pointer' }}>
              <input type="checkbox" checked={!!prefs.notifications}
                     onChange={async e => {
                       const on = e.target.checked
                       if (on && typeof Notification !== 'undefined' && Notification.permission !== 'granted') {
                         try { await Notification.requestPermission() } catch { /* unsupported */ }
                       }
                       const granted = typeof Notification !== 'undefined' && Notification.permission === 'granted'
                       // never persist an unusable pref: a denied prompt must not
                       // leave the toggle looking ON while nothing can fire
                       setPrefs({ notifications: on && granted })
                       setPrefsState(getPrefs())
                       if (on && !granted) toast('Permission denied — allow notifications for this site (lock icon in the address bar)')
                     }} />
              🔔 Desktop notifications on critical threats
            </label>
            <button className="abtn" style={{ marginTop: 8, marginLeft: 26 }} onClick={async () => {
              if (typeof Notification === 'undefined') { toast('Notifications not supported in this browser'); return }
              let p = Notification.permission
              if (p === 'default') { try { p = await Notification.requestPermission() } catch { p = 'denied' } }
              if (p !== 'granted') { toast('Permission: ' + p + ' — allow this site in the lock icon menu, then retry'); return }
              try {
                new Notification('Who is comming — test', { body: 'If you can read this, notifications work.' })
                toast('Test notification sent')
              } catch { toast('Notification failed — check browser console (F12)') }
            }}>🔔 Send test</button>
            <p style={{ fontSize: 10.5, color: '#71717a', margin: '8px 0 0 26px' }}>
              {typeof Notification === 'undefined'
                ? 'Not supported by this browser.'
                : Notification.permission === 'granted' ? 'Permission granted — you will get a popup for critical events. Use "Send test" to confirm.'
                : Notification.permission === 'denied' ? 'Permission denied — enable it in your browser site settings (lock icon).'
                : 'You will be asked for permission when enabling.'}
            </p>
          </div>

          <div className="glass" style={{ borderRadius: 12, padding: 14 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 6 }}>Home location</div>
            <p style={{ fontSize: 10.5, color: '#71717a', margin: '0 0 8px' }}>
              The map places your home from your public IP's geolocation, which only
              resolves to the ISP's registered city (often far from the real position).
              Set your actual position once and all map arcs will originate from it.
              "Use precise location" asks your browser for GPS/WiFi position (meters
              accurate, needs your consent). Alternatively right-click anywhere in
              Google Maps for coordinates.
            </p>
            {(() => {
              const ov = getHomeOverride()
              return (
                <div style={{ fontSize: 11, color: ov ? '#e4e4e7' : '#71717a', marginBottom: 8 }}>
                  {ov
                    ? <>Manual override active: <span className="mono">{ov[0].toFixed(4)}, {ov[1].toFixed(4)}</span></>
                    : <>Auto: public-IP geolocation {wan?.ip ? <span className="mono">({wan.ip})</span> : <span style={{ color: '#52525b' }}>detecting…</span>}</>}
                </div>
              )
            })()}
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <input className="flow-search" style={{ width: 110 }} placeholder="latitude" value={homeLat}
                     onChange={e => setHomeLat(e.target.value)} />
              <input className="flow-search" style={{ width: 110 }} placeholder="longitude" value={homeLon}
                     onChange={e => setHomeLon(e.target.value)} />
              <button className="abtn" onClick={async () => {
                toast('Asking browser for precise location…')
                const r = await requestPreciseHome()
                if (!r) { toast('Precise location unavailable — denied or unsupported. Use manual coordinates.'); return }
                setHomeOverride(r.pos)
                setHomeLat(r.pos[0].toFixed(4)); setHomeLon(r.pos[1].toFixed(4))
                void setWanGeo(r.pos[0], r.pos[1]) // server-side RTT check uses the same vantage
                toast(`Precise location set (±${Math.round(r.accuracyM)} m) — arcs now originate there`)
              }}>📍 Use precise location</button>
              <button className="abtn" onClick={() => {
                const lat = parseFloat(homeLat.trim())
                const lon = parseFloat(homeLon.trim())
                if (isNaN(lat) || isNaN(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) {
                  toast('Invalid coordinates — example: 14.55, 121.02')
                  return
                }
                setHomeOverride([lat, lon])
                void setWanGeo(lat, lon)
                toast('Home position set — map marker and arcs updated')
              }}>Set home position</button>
              <button className="abtn" onClick={() => {
                setHomeOverride(null)
                setHomeLat(''); setHomeLon('')
                toast('Cleared — using auto-detected public-IP location')
              }}>Use auto-detected</button>
            </div>
          </div>

          <div className="glass" style={{ borderRadius: 12, padding: 14 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 10 }}>Data retention</div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <select className="flow-search" style={{ maxWidth: 140 }} value={retention?.days ?? 0}
                      onChange={async e => {
                        const days = Number(e.target.value)
                        const res = await setRetention(days)
                        if (res) { setRetentionState(res); setSaved('retention saved ✓'); setTimeout(() => setSaved(''), 2500) }
                      }}>
                <option value={0}>Keep forever</option>
                <option value={1}>1 day</option>
                <option value={7}>7 days</option>
                <option value={30}>30 days</option>
              </select>
              <span style={{ fontSize: 11, color: '#71717a' }}>
                {retention
                  ? retention.days === 0 ? 'no automatic pruning'
                  : `pruning flows+threats older than ${retention.days}d (${retention.mode === 'policy' ? 'Timescale policy' : 'periodic delete'})`
                  : '—'}
              </span>
            </div>
            <p style={{ fontSize: 10.5, color: '#71717a', margin: '8px 0 0' }}>
              Applies to the TimescaleDB flow + threat history. {saved}
            </p>
          </div>

          <div className="glass" style={{ borderRadius: 12, padding: 14 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 10 }}>WAN IP</div>
            <div style={{ display: 'flex', gap: 8 }}>
              <input className="flow-search mono" style={{ maxWidth: 200 }} value={wanInput}
                     onChange={e => setWanInput(e.target.value)} placeholder="e.g. 112.198.x.x" />
              <button className="abtn ok" onClick={async () => {
                if (await setWan(wanInput)) {
                  setWanState({ ip: wanInput, mode: 'manual' })
                  setSaved('saved ✓')
                  setTimeout(() => setSaved(''), 2000)
                }
              }}>Save</button>
            </div>
            <p style={{ fontSize: 10.5, color: '#71717a', margin: '8px 0 0' }}>
              Detected: <span className="mono" style={{ color: '#a1a1aa' }}>{wan?.ip || 'detecting…'}</span> ({wan?.mode ?? '—'})
              — override only if it's wrong. {saved}
            </p>
          </div>

          <div className="glass" style={{ borderRadius: 12, padding: 14 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 10 }}>Alerting</div>
            <p style={{ fontSize: 11, color: '#71717a', margin: 0 }}>
              Webhook / Telegram / email are configured on the ingestion service
              (<span className="mono">ALERT_* env vars</span>) — see README Phase 6.
            </p>
          </div>

          <p style={{ fontSize: 10, color: '#52525b', margin: '2px 4px 0' }}>
            IP geolocation by <a href="https://db-ip.com" target="_blank" rel="noreferrer" style={{ color: '#a1a1aa', textDecoration: 'none' }}>DB-IP</a>
            {' '}(IP to City Lite, CC BY 4.0) · cross-checked with ip-api.com.
          </p>
        </div>
      </div>
    </div>
  )
}

function Row({ k, v, good }: { k: string; v: string; good?: boolean }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, padding: '4px 0' }}>
      <span style={{ color: '#71717a' }}>{k}</span>
      <span className="mono" style={{ color: good === undefined ? '#d4d4d8' : good ? '#34d399' : '#f87171' }}>{v}</span>
    </div>
  )
}
