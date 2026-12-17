// Screenshot the Threats view (verifies the Data Exfil direction rendering).
const puppeteer = require('puppeteer-core')

;(async () => {
  const browser = await puppeteer.launch({
    executablePath: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    headless: 'new',
    args: ['--window-size=1600,900', '--disable-gpu'],
    defaultViewport: { width: 1600, height: 900 },
  })
  const page = await browser.newPage()
  await page.goto('http://localhost:3000', { waitUntil: 'domcontentloaded' })
  await new Promise(r => setTimeout(r, 4000))
  // click the Threats nav item in the sidebar
  const clicked = await page.evaluate(() => {
    const nodes = [...document.querySelectorAll('a,button,div,span')]
    const el = nodes.find(n => n.textContent?.trim() === 'Threats')
    if (el) { el.click(); return true }
    return false
  })
  console.log('threats nav clicked:', clicked)
  await new Promise(r => setTimeout(r, 6000))
  await page.screenshot({ path: 'C:/Users/Tristan/AppData/Local/Temp/opencode/threats.png' })
  console.log('saved threats.png')
  await browser.close()
})().catch(e => { console.error(e); process.exit(1) })
