// 화면 로딩 시간 측정: 첫 방문(빈 캐시의 로그인 화면)과 로그인 뒤 화면별 반복 방문.
//   (cd scripts/capture && NODE_PATH=$PWD/node_modules ./run.sh <이 파일> <결과 JSON> <경로…>)
// 값: ttfb=서버 첫 바이트, dcl=DOMContentLoaded, load=load 이벤트(ms, 브라우저의 Navigation Timing), kb=전송 바이트, req=요청 수, heap=JS 힙(MiB)
const fs = require('fs');
const { chromium } = require('playwright-core');
const { session, base } = require('/home/guru/security-operations-center/scripts/capture/lib.js');
const N = +(process.env.N || 7);
const med = a => { const s = [...a].sort((x, y) => x - y); return s[s.length >> 1]; };
const grab = () => { const n = performance.getEntriesByType('navigation')[0], r = performance.getEntriesByType('resource');
  return { ttfb: n.responseStart, dcl: n.domContentLoadedEventEnd, load: n.loadEventEnd, kb: (n.transferSize + r.reduce((s, x) => s + x.transferSize, 0)) / 1024,
    req: 1 + r.length, heap: performance.memory ? performance.memory.usedJSHeapSize / 1048576 : 0,
    big: r.filter(x => x.transferSize > 50000).map(x => x.name.split('/').pop().split('?')[0] + ' ' + Math.round(x.transferSize / 1024) + 'KiB ' + Math.round(x.duration) + 'ms') }; };
const sum = rows => ({ n: rows.length, ...Object.fromEntries(['ttfb', 'dcl', 'load', 'kb', 'req', 'heap'].map(k => [k, Math.round(med(rows.map(r => r[k])) * 10) / 10])), load_max: Math.round(Math.max(...rows.map(r => r.load))), big: rows[0].big });
(async () => {
  const [out, ...paths] = process.argv.slice(2), res = { base, when: new Date().toISOString(), n: N, cold_login: null, warm: {} };
  const spki = process.env.HNSOC_SPKI || '', loop = /^https:\/\/127\.0\.0\.1/.test(base);
  const b = await chromium.launch({ args: spki ? ['--ignore-certificate-errors-spki-list=' + spki] : [] });
  const cold = [];
  for (let i = 0; i < N; i++) {   // 매번 새 브라우저 컨텍스트 = 빈 캐시
    const ctx = await b.newContext({ ignoreHTTPSErrors: !spki && loop, viewport: { width: 1366, height: 768 } }), p = await ctx.newPage();
    await p.goto(base + '/login', { waitUntil: 'load' }); await p.evaluate(() => document.fonts.ready); await p.waitForTimeout(300);
    cold.push(await p.evaluate(grab)); await ctx.close();
  }
  await b.close();
  res.cold_login = sum(cold);
  const s = await session({});
  for (const path of paths) {
    const rows = [];
    for (let i = 0; i < N + 1; i++) { await s.page.goto(base + path, { waitUntil: 'load' }); await s.page.waitForTimeout(150); if (i) rows.push(await s.page.evaluate(grab)); }  // 첫 번은 버린다
    res.warm[path] = sum(rows);
  }
  await s.browser.close();
  fs.writeFileSync(out, JSON.stringify(res, null, 1));
  console.log('cold /login', JSON.stringify(res.cold_login));
  for (const [k, v] of Object.entries(res.warm)) console.log(k, JSON.stringify({ ...v, big: undefined }));
})().catch(e => { console.error(e.message); process.exit(1); });
