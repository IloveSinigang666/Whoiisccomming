// User preferences persisted in localStorage. Bus-notified on change.
import { bus } from './bus'

export interface Prefs {
  /** desktop notification on critical threats (Notification API) */
  notifications?: boolean
}

const KEY = 'wic-prefs'

const DEFAULTS: Prefs = {}

export function getPrefs(): Prefs {
  try {
    const raw = localStorage.getItem(KEY)
    if (!raw) return { ...DEFAULTS }
    return { ...DEFAULTS, ...JSON.parse(raw) }
  } catch {
    return { ...DEFAULTS }
  }
}

export function setPrefs(patch: Partial<Prefs>) {
  const next = { ...getPrefs(), ...patch }
  try {
    localStorage.setItem(KEY, JSON.stringify(next))
  } catch {
    /* private mode */
  }
  // broadcast for future consumers; App reads getPrefs() fresh per event
  bus.emit('prefs', next)
}
