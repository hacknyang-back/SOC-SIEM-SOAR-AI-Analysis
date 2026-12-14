// Real console: nothing on the login page may stick out of its container or the viewport, at desktop and phone widths.
const { chromium } = require('playwright-core');
(async () => {
  const b = await chromium.launch(); let bad = 0;
  for (const [w, h] of [[1366, 768], [390, 800], [1920, 1080]]) {
    const c = await b.newContext({ viewport: { width: w, height: h }, ignoreHTTPSErrors: true }); const p = await c.newPage();
    const errs = []; p.on('console', m => { if (m.type() === 'error') errs.push(m.text().slice(0, 80)); });
    await p.goto(process.argv[2] + '/login');
    const r = await p.evaluate(() => {
      const m = document.querySelector('main').getBoundingClientRect();
      const out = [...document.querySelectorAll('main input, main button, main p, main h1')].filter(e => { const b = e.getBoundingClientRect(); return b.left < m.left - 1 || b.right > m.right + 1; }).length;
      const img = document.querySelector('.login-id img');
      return { scrollW: document.documentElement.scrollWidth, out, img: img.complete && img.naturalWidth > 0, focus: document.activeElement.name };
    });
    const ok = r.scrollW <= w && r.out === 0 && r.img && r.focus === 'username' && !errs.length; if (!ok) bad++;
    console.log(`${ok ? 'PASS' : 'FAIL'} ${w}x${h} ${JSON.stringify(r)} console-errors=${errs.length}`);
    await c.close();
  }
  await b.close(); process.exit(bad ? 1 : 0);
})();
