// Capture WS threat events (live path verification: dir/host fields).
const puppeteer = require('puppeteer-core')
const fs = require('fs')

;(async () => {
  const browser = await puppeteer.launch({
    executablePath: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    headless: 'new',
    args: ['--window-size=1600,900', '--disable-gpu'],
    defaultViewport: { width: 1600, height: 900 },
  })
  const page = await browser.newPage()
  const cdp = await page.target().createCDPSession()
  await cdp.send('Network.enable')

  const threats = []
  cdp.on('Network.webSocketFrameReceived', e => {
    try {
      const msg = JSON.parse(e.response.payloadData)
      if (msg.kind === 'threat' && msg.threat) threats.push(msg.threat)
    } catch {}
  })

  await page.goto('http://localhost:3000', { waitUntil: 'domcontentloaded' })
  const secs = Number(process.argv[2] || 45)
  await new Promise(r => setTimeout(r, secs * 1000))

  fs.writeFileSync('C:/Users/Tristan/AppData/Local/Temp/opencode/wsthreats.json', JSON.stringify(threats, null, 1))
  console.log('captured', threats.length, 'threat events')
  for (const t of threats) {
    console.log(`  [${t.severity}] ${t.kind} dir=${t.dir || '-'} host=${t.host || '-'} src=${t.src} — ${t.desc.slice(0, 70)}`)
  }
  await browser.close()
})().catch(e => { console.error(e); process.exit(1) })
