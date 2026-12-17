// Frames-only capture (Manila override): 10 shots at 1.2s while an external
// download runs through the real host network stack.
const puppeteer = require('puppeteer-core')

;(async () => {
  const browser = await puppeteer.launch({
    executablePath: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    headless: 'new',
    args: ['--window-size=1600,900', '--disable-gpu'],
    defaultViewport: { width: 1600, height: 900 },
  })
  const page = await browser.newPage()
  await page.evaluateOnNewDocument(() => {
    localStorage.setItem('wic-home-override', JSON.stringify([14.55, 121.02]))
  })
  await page.goto('http://localhost:3000', { waitUntil: 'domcontentloaded' })
  await new Promise(r => setTimeout(r, 6000))
  for (let i = 0; i < 10; i++) {
    await page.screenshot({ path: `C:/Users/Tristan/AppData/Local/Temp/opencode/df${i}.png` })
    await new Promise(r => setTimeout(r, 1200))
  }
  console.log('frames done')
  await browser.close()
})().catch(e => { console.error(e); process.exit(1) })
