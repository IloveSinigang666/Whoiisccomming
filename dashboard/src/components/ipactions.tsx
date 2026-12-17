import { copyText } from '../lib/clipboard'
import { intelLinks } from '../lib/intel_links'

export function CopyIp({ ip }: { ip: string }) {
  return (
    <button className="abtn" style={{ padding: '1px 5px', fontSize: 9.5, opacity: 0.6 }}
      title={`Copy ${ip}`}
      onClick={e => {
        e.stopPropagation()
        copyText(ip)
        const b = e.currentTarget
        b.textContent = 'OK'
        setTimeout(() => { b.textContent = 'CP' }, 1200)
      }}>CP</button>
  )
}

export function IntelLinks({ ip }: { ip: string }) {
  return (
    <span style={{ display: 'inline-flex', gap: 3, marginLeft: 4 }}>
      {intelLinks(ip).map(l => (
        <a key={l.name} href={l.url} target="_blank" rel="noopener noreferrer"
           className="abtn" style={{ padding: '1px 4px', fontSize: 9, textDecoration: 'none', opacity: 0.5 }}
           title={`Lookup on ${l.name}`}>
          {l.name[0]}
        </a>
      ))}
    </span>
  )
}
