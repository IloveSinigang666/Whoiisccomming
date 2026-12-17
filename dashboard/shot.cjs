// Headless screenshot of the live dashboard (real time, waits for arcs)
const puppeteer = require('puppeteer-core')

const out = process.argv[2] || 'C:/Users/Tristan/AppData/Local/Temp/opencode/map4.png'
const waitMs = Number(process.argv[3] || 12000)

;(async () => {
  const browser = await puppeteer.launch({
    executablePath: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    headless: 'new',
    args: ['--window-size=1600,900', '--disable-gpu'],
    defaultViewport: { width: 1600, height: 900 },
  })
  const page = await browser.newPage()
  await page.goto('http://localhost:3000', { waitUntil: 'domcontentloaded' })
  await new Promise(r => setTimeout(r, waitMs))
  await page.screenshot({ path: out })
  await browser.close()
  console.log('saved', out)
})().catch(e => { console.error(e.message); process.exit(1) })
