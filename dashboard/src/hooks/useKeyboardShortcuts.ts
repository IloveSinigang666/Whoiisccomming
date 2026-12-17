import { useEffect } from 'react'

const VIEW_KEYS: Record<string, string> = {
  '1': 'overview',
  '2': 'traffic',
  '3': 'devices',
  '4': 'threats',
  '5': 'reports',
  '6': 'servers',
  '7': 'settings',
  '8': 'watchlist',
}

export function useKeyboardShortcuts(
  onNavigate: (v: string) => void,
  onQuarantine: () => void,
  onReplay: () => void,
  onMapGlobal: () => void,
  onMapMyNet: () => void,
  enabled: boolean,
) {
  useEffect(() => {
    if (!enabled) return
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement).tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA') return
      if (e.ctrlKey || e.metaKey || e.altKey) return

      const view = VIEW_KEYS[e.key]
      if (view) { onNavigate(view); return }
      if (e.key.toLowerCase() === 'q') { onQuarantine(); return }
      if (e.key.toLowerCase() === 'r') { onReplay(); return }
      if (e.key.toLowerCase() === 'g') { onMapGlobal(); return }
      if (e.key.toLowerCase() === 'm') { onMapMyNet(); return }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onNavigate, onQuarantine, onReplay, onMapGlobal, onMapMyNet, enabled])
}
