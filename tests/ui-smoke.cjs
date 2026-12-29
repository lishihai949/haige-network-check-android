const fs = require('fs');
const path = require('path');
let playwright;
try { playwright = require('playwright'); }
catch (_) { playwright = require('/opt/vm/preinstall/npm-global/lib/node_modules/playwright'); }
const { chromium } = playwright;
const chromiumPath = process.env.CHROMIUM_PATH || (fs.existsSync('/usr/local/bin/chromium') ? '/usr/local/bin/chromium' : undefined);

(async () => {
  const root = path.resolve(__dirname, '..');
  const report = JSON.parse(fs.readFileSync(path.join(__dirname, 'mock-report.json'), 'utf8'));
  report.generatedAtMs = Date.now();
  const browser = await chromium.launch({
    executablePath: chromiumPath,
    headless: true,
    args: ['--no-sandbox']
  });
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1 });
  const errors = [];
  const externalRequests = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('request', req => {
    if (/^https?:/.test(req.url())) externalRequests.push(req.url());
  });
  await page.addInitScript(({ mock }) => {
    window.__copied = '';
    window.__shared = '';
    window.Android = {
      startScan(expected) {
        window.onNativeProgress('mock', '正在生成模拟测试报告…');
        setTimeout(() => window.onNativeResult(JSON.stringify(mock)), 60);
      },
      queryDns(domain, type) {
        setTimeout(() => window.onQueryResult(JSON.stringify({
          ok: true, domain, type, status: 0, elapsedMs: 23,
          values: [type === 28 ? '2001:db8::20' : '192.0.2.20']
        })), 30);
      },
      copyText(text) { window.__copied = text; },
      shareText(text) { window.__shared = text; }
    };
  }, { mock: report });

  await page.goto('file://' + path.join(root, 'app/src/main/assets/index.html'));
  await page.click('#scanButton');
  await page.waitForSelector('#results:not(.hidden)');
  await page.waitForFunction(() => document.getElementById('ipQuality').textContent.includes('192.0.2.10'));
  const summary = await page.textContent('#overview');
  if (!summary.includes('37 ms')) throw new Error('HTTPS summary was not rendered');
  const doh = await page.textContent('#dohResults');
  for (const provider of ['阿里 DNS', '腾讯 DNSPod', '360 DNS', 'Cloudflare', 'Google']) {
    if (!doh.includes(provider)) throw new Error('Missing provider: ' + provider);
  }
  await page.click('#copyButton');
  await page.waitForFunction(() => window.__copied.includes('海哥网络检测报告'));
  await page.click('#shareButton');
  await page.waitForFunction(() => window.__shared.includes('proxycheck'));
  await page.fill('#domain', 'example.com');
  await page.click('#queryButton');
  await page.waitForFunction(() => document.getElementById('queryResult').textContent.includes('192.0.2.20'));
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: path.join(root, 'docs/app-preview.png'), fullPage: false });

  const widths = [320, 390, 768];
  for (const width of widths) {
    await page.setViewportSize({ width, height: 844 });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    if (overflow > 1) throw new Error(`Horizontal overflow at ${width}px: ${overflow}px`);
  }
  if (errors.length) throw new Error('JavaScript errors: ' + errors.join(' | '));
  if (externalRequests.length) throw new Error('Unexpected external UI requests: ' + externalRequests.join(', '));
  await browser.close();
  console.log('UI_SMOKE_OK: rendering, scan, report copy/share, domain query, responsive widths 320/390/768, no JS errors, no external UI requests');
})().catch(async error => {
  console.error(error);
  process.exit(1);
});
