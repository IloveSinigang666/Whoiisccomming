// Port service names + risk hints (R8). Greyscale console — risk is text.

export interface PortMeta {
  name: string
  risk?: string
}

const PORT_META: Record<number, PortMeta> = {
  21: { name: 'FTP', risk: 'legacy plaintext' },
  22: { name: 'SSH', risk: 'brute-force magnet' },
  23: { name: 'Telnet', risk: 'legacy plaintext — should not be open' },
  25: { name: 'SMTP' },
  53: { name: 'DNS' },
  80: { name: 'HTTP', risk: 'plaintext' },
  123: { name: 'NTP' },
  135: { name: 'RPC', risk: 'Windows attack surface' },
  139: { name: 'NetBIOS', risk: 'legacy — often probed' },
  443: { name: 'HTTPS' },
  445: { name: 'SMB', risk: 'WannaCry / EternalBlue target' },
  1433: { name: 'MSSQL', risk: 'exposed DB' },
  1883: { name: 'MQTT', risk: 'IoT — often unauthenticated' },
  3306: { name: 'MySQL', risk: 'exposed DB' },
  3389: { name: 'RDP', risk: 'brute-force magnet' },
  5900: { name: 'VNC', risk: 'often unauthenticated' },
  6379: { name: 'Redis', risk: 'unauth access' },
  8080: { name: 'HTTP alt' },
  8443: { name: 'HTTPS alt' },
  9100: { name: 'Printer/raw' },
}

export function portMeta(port: number): PortMeta {
  return PORT_META[port] ?? { name: String(port) }
}

export function portLabel(port: number): string {
  const m = PORT_META[port]
  if (!m) return String(port)
  return m.risk ? `${m.name} ⚠` : m.name
}
