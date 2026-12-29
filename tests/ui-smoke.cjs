const fs = require('fs');
const path = require('path');
let playwright;
try { playwright = require('playwright'); }
catch (_) { playwright = require('/opt/vm/preinstall/npm-global/lib/node_modules/playwright'); }
const { chromium } = playwright;
const chromiumPath = process.env.CHROMIUM_PATH || (fs.existsSync('/usr/local/bin/chromium') ? '/usr/local/bin/chromium' : undefined);

(async () => {
  const root = path.resolve(__dirname, '..');
  const deep = JSON.parse(fs.readFileSync(path.join(__dirname, 'mock-report.json'), 'utf8'));
  deep.generatedAtMs = Date.now();
  const quick = JSON.parse(JSON.stringify(deep));
  quick.scanMode = 'quick';
  quick.scanModeLabel = '快速检测';
  quick.coverage = '模拟快速检测核心项目';
  quick.ipQuality = { skipped: true, reason: '快速模式跳过第三方 IP 风险' };
  delete quick.doh;
  delete quick.udpWhoami;
  quick.httpsQuality.totalCount = 2;
  quick.httpsQuality.successCount = 2;
  quick.httpsQuality.attempts = quick.httpsQuality.attempts.slice(0, 2);

  const browser = await chromium.launch({ executablePath: chromiumPath, headless: true, args: ['--no-sandbox'] });
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, colorScheme: 'light' });
  const errors = [];
  const externalRequests = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('request', req => { if (/^https?:/.test(req.url())) externalRequests.push(req.url()); });
  await page.addInitScript(({ quick, deep }) => {
    window.__copied = '';
    window.__shared = '';
    window.Android = {
      startScan(mode) {
        window.onNativeProgress('mock', mode === 'deep' ? '正在模拟深度检测…' : '正在模拟快速检测…');
        setTimeout(() => window.onNativeResult(JSON.stringify(mode === 'deep' ? deep : quick)), 60);
      },
      startSpeedTest() {
        setTimeout(() => window.onSpeedProgress(JSON.stringify({ stage: 'latency', latencyMs: 18 })), 30);
        setTimeout(() => window.onSpeedProgress(JSON.stringify({ stage: 'download', bytes: 10000000, mbps: 72.5 })), 60);
        setTimeout(() => window.onSpeedProgress(JSON.stringify({ stage: 'upload', bytes: 1000000, mbps: 36.2 })), 90);
        setTimeout(() => window.onSpeedResult(JSON.stringify({ ok: true, partial: false, latencyMs: 18, downloadMbps: 96.4, uploadMbps: 42.1, bytesDownloaded: 20000000, bytesUploaded: 1000000 })), 140);
      },
      queryDns(domain, type) {
        setTimeout(() => window.onQueryResult(JSON.stringify({ ok: true, domain, type, status: 0, elapsedMs: 23, values: [type === 28 ? '2001:db8::20' : '192.0.2.20'] })), 30);
      },
      copyText(text) { window.__copied = text; },
      shareText(text) { window.__shared = text; }
    };
  }, { quick, deep });

  await page.goto('file://' + path.join(root, 'app/src/main/assets/index.html'));
  if (await page.locator('#expected').count()) throw new Error('Expected-DNS selector still exists');
  await page.click('#scanButton');
  await page.waitForSelector('#results:not(.hidden)');
  await page.waitForSelector('#verdict.good');
  await page.waitForFunction(() => JSON.parse(document.getElementById('rawReport').textContent).scanMode === 'quick');
  const summary = await page.textContent('#summary');
  for (const expected of ['37 ms', '未发现', '已加密', '192.0.2.10', '2001:db8::10', '未检测']) {
    if (!summary.includes(expected)) throw new Error('Missing quick summary value: ' + expected);
  }
  if (await page.locator('#dohSection').isVisible()) throw new Error('Quick mode must hide deep DoH checks');
  if (await page.locator('#ipQualitySection').isVisible()) throw new Error('Quick mode must hide third-party IP risk details');
  if (await page.locator('#rawReport').isVisible()) throw new Error('Raw JSON should be collapsed');
  await page.click('#copyButton');
  await page.waitForFunction(() => window.__copied.includes('快速检测'));

  await page.click('#deepScanButton');
  await page.waitForFunction(() => JSON.parse(document.getElementById('rawReport').textContent).scanMode === 'deep');
  await page.waitForFunction(() => !document.getElementById('dohSection').classList.contains('hidden'));
  const doh = await page.textContent('#dohResults');
  for (const provider of ['阿里 DNS', '腾讯 DNSPod', '360 DNS', 'Cloudflare', 'Google']) {
    if (!doh.includes(provider)) throw new Error('Missing deep provider: ' + provider);
  }
  if (!(await page.textContent('#ipQuality')).includes('192.0.2.10')) throw new Error('Deep IP risk data missing');
  await page.click('#shareButton');
  await page.waitForFunction(() => window.__shared.includes('proxycheck') && window.__shared.includes('深度检测'));

  await page.click('#advancedCard > summary');
  await page.click('#queryDetails > summary');
  await page.fill('#domain', 'example.com');
  await page.click('#queryButton');
  await page.waitForFunction(() => document.getElementById('queryResult').textContent.includes('192.0.2.20'));
  await page.click('#advancedCard > summary');

  await page.evaluate(() => {
    const value = JSON.parse(document.getElementById('rawReport').textContent);
    value.dnsLeak.assessment = { status: 'bad', title: '疑似 DNS 泄露', provider: '阿里 DNS / Google DNS', message: '模拟异常测试' };
    window.onNativeResult(JSON.stringify(value));
  });
  await page.waitForSelector('#verdict.bad');
  if (!(await page.textContent('#overallTitle')).includes('疑似 DNS 泄露')) throw new Error('Red warning was not rendered');
  await page.evaluate(mock => window.onNativeResult(JSON.stringify(mock)), deep);
  await page.waitForSelector('#verdict.good');

  await page.emulateMedia({ colorScheme: 'dark' });
  await page.waitForFunction(() => getComputedStyle(document.body).backgroundColor === 'rgb(0, 0, 0)');
  await page.evaluate(() => { document.getElementById('toast').classList.remove('show'); window.scrollTo(0, 0); });
  await page.screenshot({ path: path.join(root, 'docs/app-preview-dark.png'), fullPage: false });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.waitForFunction(() => getComputedStyle(document.body).backgroundColor === 'rgb(245, 245, 247)');
  await page.screenshot({ path: path.join(root, 'docs/app-preview.png'), fullPage: false });

  await page.click('#speedButton');
  await page.waitForFunction(() => document.getElementById('speedState').textContent.includes('测速完成'));
  if ((await page.textContent('#downloadSpeed')) !== '96.4') throw new Error('Download speed was not rendered');
  if ((await page.textContent('#uploadSpeed')) !== '42.1') throw new Error('Upload speed was not rendered');
  if ((await page.textContent('#speedLatency')) !== '18') throw new Error('Latency was not rendered');
  const needle = await page.locator('#speedNeedle').evaluate(node => ({ transform: node.style.transform, transition: getComputedStyle(node).transitionProperty }));
  if (!needle.transform || needle.transform.includes('-90')) throw new Error('Speed needle did not move');
  if (!needle.transition.includes('transform')) throw new Error('Speed needle animation is missing');
  await page.locator('#speedCard').screenshot({ path: path.join(root, 'docs/speed-preview.png') });

  for (const width of [320, 390, 768]) {
    await page.setViewportSize({ width, height: 844 });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    if (overflow > 1) throw new Error(`Horizontal overflow at ${width}px: ${overflow}px`);
  }
  if (errors.length) throw new Error('JavaScript errors: ' + errors.join(' | '));
  if (externalRequests.length) throw new Error('Unexpected external UI requests: ' + externalRequests.join(', '));
  await browser.close();
  console.log('ANDROID_UI_SMOKE_OK: quick/deep separation, auto DNS, green/red states, real speed-test bridge UI, animated gauge, copy/share, domain query, system light/dark, responsive widths 320/390/768');
})().catch(error => { console.error(error); process.exit(1); });
