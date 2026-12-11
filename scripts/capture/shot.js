// 화면 캡처(헤드리스 Chromium 1366×768). 제품 의존성이 아니라 검증 도구다.
//   준비:  cd scripts/capture && npm ci && npx playwright-core install chromium-headless-shell
//   실행:  node shot.js <출력 폴더> <light|dark|en> <경로>...      예) node shot.js /tmp/out dark / /incidents/3
//   경로 뒤에 @@<CSS 선택자>를 붙이면 그 요소를 누른 뒤 찍는다.   예) "/alerts?view=list@@tbody tr"
// 환경변수: HNSOC_VERIFY_PW(필수, 비밀번호), HNSOC_USER(기본 soc-verify), HNSOC_BASE(기본 설치된 콘솔)
// 설치된 콘솔의 검증 계정으로 찍을 때(비밀번호가 화면·명령 인자에 나오지 않게):
//   sudo sh -c 'HNSOC_VERIFY_PW="$(cat /etc/hacknyang-soc/verify-account.pass)" exec sudo -u "$SUDO_USER" --preserve-env=HNSOC_VERIFY_PW node shot.js <출력 폴더> light /'
const { chromium } = require('playwright-core');
(async () => {
  const [out, theme, ...paths] = process.argv.slice(2);
  const base = process.env.HNSOC_BASE || 'https://192.168.111.155:8443';
  const pw = process.env.HNSOC_VERIFY_PW;
  if (!out || !paths.length || !pw) { console.error('사용: HNSOC_VERIFY_PW=… node shot.js <출력 폴더> <light|dark|en> <경로>...'); process.exit(2); }
  const b = await chromium.launch();
  const ctx = await b.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1366, height: 768 } });
  const page = await ctx.newPage();
  const errs = [];
  page.on('console', m => { if (m.type() === 'error') errs.push(page.url() + ' ' + m.text()); });
  page.on('pageerror', e => errs.push(page.url() + ' ' + e.message));
  await page.goto(base + '/login');
  await page.fill('[name=username]', process.env.HNSOC_USER || 'soc-verify'); await page.fill('[name=password]', pw);
  await Promise.all([page.waitForNavigation(), page.click('button[type=submit], form button')]);
  if (theme === 'dark') await ctx.addCookies([{ name: 'theme', value: 'dark', url: base }]);
  if (theme === 'en') await ctx.addCookies([{ name: 'lang', value: 'en', url: base }]);
  for (const p of paths) {
    const [path, action] = p.split('@@');
    const r = await page.goto(base + path);
    if (action) { await page.click(action); await page.waitForTimeout(600); }
    const name = (path.replace(/[^a-z0-9]+/gi, '_').replace(/^_|_$/g, '') || 'dashboard') + (action ? '_act' : '') + (theme === 'light' ? '' : '_' + theme);
    await page.screenshot({ path: `${out}/${name}.png`, fullPage: false });
    const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    console.log(r.status(), path, 'hscroll=' + over);
  }
  console.log(errs.length ? 'CONSOLE ERRORS:\n' + errs.join('\n') : 'no console errors');
  await b.close();
})();
