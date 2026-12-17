// Capture WS flow events to find flows with suspicious (mid-ocean) geo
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

  const flows = []
  cdp.on('Network.webSocketFrameReceived', e => {
    try {
      const msg = JSON.parse(e.response.payloadData)
      if (msg.kind === 'flow' && msg.flow) flows.push(msg.flow)
      else if (msg.snapshot && msg.snapshot.flows) flows.push(...msg.snapshot.flows)
    } catch {}
  })

  await page.goto('http://localhost:3000', { waitUntil: 'domcontentloaded' })
  await new Promise(r => setTimeout(r, 20000))

  fs.writeFileSync('C:/Users/Tristan/AppData/Local/Temp/opencode/wsflows.json', JSON.stringify(flows, null, 1))
  console.log('captured', flows.length, 'flow events')
  await browser.close()
})().catch(e => { console.error(e.message); process.exit(1) })
