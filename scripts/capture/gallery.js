// README 갤러리 촬영: 실제 콘솔 화면을 찍되, 실습망 주소·호스트 이름·계정을 문서용 값으로 바꾼 뒤 찍는다.
//   실행: scripts/capture/run.sh gallery.js <출력 폴더>
// 바꾸는 것은 화면에 그려진 글자뿐이다(DB와 서버는 그대로). 주소는 RFC 5737 문서용 대역, MAC은 RFC 7042 문서용 값.
// 찍은 직후 화면 글자에 원래 값이 남아 있으면 실패로 끝난다.
const fs = require('fs');
const { session } = require('./lib');
const { chromium } = require('playwright-core');

const SHOTS = [   // [파일 이름, 테마, 경로]
  ['dashboard', 'light', '/'],
  ['alerts', 'dark', '/alerts'],
  ['incident', 'light', '/incidents/3'],
  ['incident-ai', 'dark', '/incidents/3?tab=ai'],
  ['incident-response', 'light', '/incidents/3?tab=response'],
  ['incident-timeline', 'dark', '/incidents/30?tab=timeline'],
  ['explorer', 'dark', '/explorer?q=hnsoc-01b-nouser&range=7d'],   // Scenario 01B의 실제 로그
  ['mitre', 'light', '/mitre'],
  ['trust', 'light', '/trust'],
];

function mask() {   // 브라우저 안에서 실행
  const R = [
    [/192\.168\.111\.(156|250)\b/g, '198.51.100.$1'], [/192\.168\.111\.(\d{1,3})\b/g, '192.0.2.$1'], [/\b10\.99\.0\.(\d{1,3})\b/g, '203.0.113.$1'],
    [/dev-linux-01/gi, 'soc-01'], [/db-02/gi, 'lab-01'], [/db-03/gi, 'lab-03'], [/DESKTOP-EV2DGOM/gi, 'lab-02'],
    [/soc-verify/g, 'student'], [/\bguru\b/g, 'student'], [/\b(?:s2-check|d7-analyst)\b/g, 'analyst'], [/\bd7-viewer\b/g, 'viewer'],
    [/\b(?:[0-9a-f]{2}:){5,}[0-9a-f]{2}\b/gi, '00:00:5e:00:53:01'],
  ];
  const fix = s => R.reduce((t, [re, to]) => t.replace(re, to), s);
  const w = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_TEXT);
  for (let n; (n = w.nextNode());) { const t = fix(n.nodeValue); if (t !== n.nodeValue) n.nodeValue = t; }
  for (const el of document.querySelectorAll('input, textarea, [title], [placeholder], option')) {
    for (const a of ['value', 'title', 'placeholder']) { const v = el.getAttribute(a); if (v && fix(v) !== v) el.setAttribute(a, fix(v)); }
    if ('value' in el && typeof el.value === 'string' && fix(el.value) !== el.value) el.value = fix(el.value);
  }
}
const LEFT = /192\.168\.|10\.99\.|dev-linux|db-0\d|DESKTOP-|soc-verify|\bguru\b|s2-check|d7-(analyst|viewer)|00:0c:29/i;
const leftover = () => (document.documentElement.innerText + ' ' + [...document.querySelectorAll('input, textarea')].map(e => e.value).join(' '));

(async () => {
  const out = process.argv[2];
  if (!out) { console.error('사용: scripts/capture/run.sh gallery.js <출력 폴더>'); process.exit(2); }
  fs.mkdirSync(out, { recursive: true });
  let bad = 0;
  for (const theme of ['light', 'dark']) {
    const s = await session({ theme });
    for (const [name, th, path] of SHOTS.filter(x => x[1] === theme)) {
      const r = await s.page.goto(s.base + path);
      await s.page.waitForTimeout(700);
      let rest = '';
      for (let i = 0; i < 3; i++) {   // 자동 갱신이 글자를 되돌릴 수 있으므로: 가리고, 찍고, 찍은 뒤에도 깨끗한지 본다
        await s.page.evaluate(mask);
        await s.page.screenshot({ path: `${out}/${name}.png` });
        rest = ((await s.page.evaluate(leftover)).match(LEFT) || [''])[0];
        if (!rest) break;
      }
      const over = await s.page.evaluate(() => (() => { const d = document.documentElement, m = document.querySelector('.hn-main'); return Math.max(d.scrollWidth - d.clientWidth, m ? m.scrollWidth - m.clientWidth : 0); })());
      const ok = r.status() === 200 && !rest && over <= 0;
      if (!ok) bad++;
      console.log((ok ? '✓ ' : '✗ ') + `${name} (${th}) ${path} — ${r.status()}, 가로 넘침 ${over}px` + (rest ? `, 남은 원래 값: ${rest}` : ''));
    }
    const logs = s.take(); if (logs.console.length) { bad++; console.log('✗ 콘솔 오류: ' + logs.console.join(' | ')); }
    await s.browser.close();
  }
  // 로그인 화면(로그인 전): 가릴 값이 없지만 같은 검사를 거친다
  const spki = process.env.HNSOC_SPKI || '';
  const b = await chromium.launch({ args: spki ? ['--ignore-certificate-errors-spki-list=' + spki] : [] });
  const p = await (await b.newContext({ viewport: { width: 1366, height: 768 } })).newPage();
  const base = process.env.HNSOC_BASE || 'https://192.168.111.155:8443';
  await p.goto(base + '/login'); await p.evaluate(mask); await p.screenshot({ path: `${out}/login.png` });
  const rest = ((await p.evaluate(leftover)).match(LEFT) || [''])[0];
  if (rest) bad++;
  console.log((rest ? '✗ ' : '✓ ') + 'login (light) /login' + (rest ? ` — 남은 원래 값: ${rest}` : ''));
  await b.close();
  console.log(bad ? `실패 ${bad}건` : `촬영 ${SHOTS.length + 1}장, 원래 값 남은 화면 0`);
  process.exit(bad ? 1 : 0);
})();
