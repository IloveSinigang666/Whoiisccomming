import { useEffect, useMemo, useRef, useState } from 'react'

type Nav = { kind: 'nav'; label: string; view: string; icon: string }
type Act = { kind: 'act'; label: string; icon: string; run: () => void }
type Cmd = Nav | Act

interface Props {
  onClose: () => void
  onNavigate: (view: string) => void
}

const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$/

export default function CommandPalette({ onClose, onNavigate }: Props) {
  const [q, setQ] = useState('')
  const [sel, setSel] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => { inputRef.current?.focus() }, [])

  const commands: Cmd[] = useMemo(() => {
    const navs: Cmd[] = [
      { kind: 'nav', label: 'Go to Overview', view: 'overview', icon: '📋' },
      { kind: 'nav', label: 'Go to Live Traffic', view: 'traffic', icon: '⚡' },
      { kind: 'nav', label: 'Go to Devices', view: 'devices', icon: '🖥️' },
      { kind: 'nav', label: 'Go to Threats', view: 'threats', icon: '⚠️' },
      { kind: 'nav', label: 'Go to Reports', view: 'reports', icon: '📊' },
      { kind: 'nav', label: 'Go to Servers & IP Intel', view: 'servers', icon: '🖧' },
      { kind: 'nav', label: 'Go to Settings', view: 'settings', icon: '⚙️' },
      { kind: 'nav', label: 'Map: Global Traffic', view: 'map-global', icon: '🌍' },
      { kind: 'nav', label: 'Map: My Network', view: 'map-mynet', icon: '🖧' },
    ]
    const out: Cmd[] = []
    const query = q.trim()
    if (IP_RE.test(query)) {
      out.push({
        kind: 'act', icon: '🔍', label: `Probe IP ${query} (intel + ports)`,
        run: () => {
          import('../lib/bus').then(({ bus }) => {
            bus.emit('intelRequest', { ip: query })
            onNavigate('servers')
          })
        },
      })
    }
    for (const n of navs) {
      if (!query || n.label.toLowerCase().includes(query.toLowerCase()) || query === '') out.push(n)
    }
    return out
  }, [q, onNavigate])

  const exec = (c: Cmd) => {
    if (c.kind === 'nav') {
      // App.tsx handles 'map-global' / 'map-mynet' by switching view + closing overlays
      onNavigate(c.view)
      onClose()
    } else {
      c.run()
      onClose()
    }
  }

  return (
    <div style={{ position: 'fixed', inset: 0, zIndex: 200, background: 'rgba(0,0,0,0.5)' }} onClick={onClose}>
      <div className="glass-strong fadein" style={{
        position: 'absolute', top: 80, left: '50%', transform: 'translateX(-50%)',
        width: 480, borderRadius: 14, overflow: 'hidden',
      }} onClick={e => e.stopPropagation()}>
        <input ref={inputRef} className="flow-search" style={{ margin: 12, width: 'calc(100% - 24px)', fontSize: 14 }}
               placeholder="Type a command or IP…"
               value={q}
               onChange={e => { setQ(e.target.value); setSel(0) }}
               onKeyDown={e => {
                 if (e.key === 'ArrowDown') { e.preventDefault(); setSel(s => Math.min(s + 1, commands.length - 1)) }
                 if (e.key === 'ArrowUp') { e.preventDefault(); setSel(s => Math.max(s - 1, 0)) }
                 if (e.key === 'Enter' && commands[sel]) exec(commands[sel])
                 if (e.key === 'Escape') onClose()
               }} />
        <div style={{ maxHeight: 320, overflowY: 'auto', paddingBottom: 8 }}>
          {commands.map((c, i) => (
            <div key={c.label} className={i === sel ? 'act-item active' : 'act-item'}
                 style={{ cursor: 'pointer', border: 'none', borderLeft: i === sel ? '3px solid #94a3b8' : '3px solid transparent' }}
                 onClick={() => exec(c)}
                 onMouseEnter={() => setSel(i)}>
              <div className="row1">
                <span>{c.icon}</span>
                <span style={{ color: '#d4d4d8', fontSize: 12.5 }}>{c.label}</span>
              </div>
            </div>
          ))}
          {commands.length === 0 && <div className="act-empty">No matching commands.</div>}
        </div>
        <div style={{ padding: '6px 14px', borderTop: '1px solid rgba(255,255,255,0.06)', fontSize: 10, color: '#52525b' }}>
          ↑↓ navigate · Enter run · Esc close
        </div>
      </div>
    </div>
  )
}
