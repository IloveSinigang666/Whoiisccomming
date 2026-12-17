/** Parse DB timestamps (ISO, may or may not carry a timezone).
 *  The API returns e.g. "2026-11-12T14:20:00+00:00" — appending 'Z' to that
 *  produces an Invalid Date, so only naive strings get the UTC marker. */
export function parseDbTime(s: string | null | undefined): Date | null {
  if (!s) return null
  if (/[Zz]$/.test(s) || /[+-]\d{2}:?\d{2}$/.test(s)) return new Date(s)
  return new Date(s + 'Z')
}

export function fmtDbTime(s: string | null | undefined): string {
  const d = parseDbTime(s)
  return d && !isNaN(d.getTime()) ? d.toLocaleString() : '—'
}
