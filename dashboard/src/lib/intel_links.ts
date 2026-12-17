export function intelLinks(ip: string): { name: string; url: string }[] {
  return [
    { name: 'AbuseIPDB', url: `https://www.abuseipdb.com/check/${ip}` },
    { name: 'Shodan', url: `https://www.shodan.io/host/${ip}` },
    { name: 'VirusTotal', url: `https://www.virustotal.com/gui/ip-address/${ip}` },
    { name: 'IPinfo', url: `https://ipinfo.io/${ip}` },
    { name: 'GreyNoise', url: `https://viz.greynoise.io/ip/${ip}` },
  ]
}
