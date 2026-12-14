// STEP 03 화면 확인: Windows·Syslog·JSON 출처의 로그가 문장으로 보이고 검색되는지, 화면에 보이는 글자를 그대로 적는다.
//   scripts/capture/run.sh step03.js <출력 폴더>     (읽기만 한다. 결과: step03-screens.txt, 화면 PNG)
const fs = require('fs');
const { session, base } = require('./lib');
const out = process.argv[2];
(async () => {
  fs.mkdirSync(out, { recursive: true });
  const s = await session({ width: 1500, height: 900 });
  const lines = [];
  const say = t => { lines.push(t); console.log(t); };
  const rows = async (title, url, shot, pick = 'tr[data-uid] td.msg, a.what') => {
    await s.page.goto(base + url);
    const t = await s.page.locator(pick).allInnerTexts();
    const uniq = [...new Set(t.map(x => x.trim().replace(/\s+/g, ' ')).filter(Boolean))];
    say(`\n## ${title}\n${url}\n행 ${t.length}개, 서로 다른 문장 ${uniq.length}개`);
    uniq.slice(0, 14).forEach(x => say('  ' + x.slice(0, 170)));
    if (shot) await s.page.screenshot({ path: `${out}/${shot}.png`, fullPage: false });
    return t.length;
  };
  await rows('Windows 경보(agent 002) 목록', '/alerts?status=all&range=24h&view=list&agent=002', 'win-alerts');
  await rows('Syslog 장비: 자산 이름(보낸 주소)으로 검색', '/explorer?range=24h&agent_name=192.168.111.40', 'syslog-device');
  await rows('Syslog 장비: 본문 검색(해석기 없는 줄)', '/explorer?range=24h&q=HNSOC-S02-UNKNOWN', 'syslog-unknown');
  await rows('외부 출발지 주소로 검색(UFW·sshd·Suricata)', '/explorer?range=24h&ip=203.0.113.77', 'ip-search');
  await rows('JSON 파일 소스(Suricata EVE) 경보', '/explorer?range=24h&kind=alert&q=suricata', 'eve-json');
  await s.page.goto(base + '/sources');
  say('\n## 데이터 소스 화면\n' + (await s.page.locator('main table tbody tr').allInnerTexts()).map(x => '  ' + x.replace(/\s+/g, ' ').slice(0, 170)).join('\n'));
  await s.page.screenshot({ path: `${out}/sources.png` });
  for (const iid of [27, 29, 30]) {
    await s.page.goto(`${base}/incidents/${iid}`);
    say(`\n## 사건 #${iid}\n  ` + (await s.page.locator('main h1').first().innerText()).replace(/\s+/g, ' '));
    await s.page.goto(`${base}/incidents/${iid}?tab=evidence`);
    const n = await s.page.locator('tr[data-evidence]').count();
    say(`  증거 ${n}건. 첫 줄: ` + (n ? (await s.page.locator('tr[data-evidence] td.msg').first().innerText()).replace(/\s+/g, ' ').slice(0, 170) : '-'));
    if (!n) continue;
    await s.page.locator('tr[data-evidence] td.msg').first().click();
    await s.page.waitForSelector('#drawer:not([hidden]) h2');
    say('  증거 상세: ' + (await s.page.locator('#drawer-body').innerText()).replace(/\s+/g, ' ').slice(0, 420));
    await s.page.screenshot({ path: `${out}/incident-${iid}-evidence.png` });
  }
  fs.writeFileSync(`${out}/step03-screens.txt`, lines.join('\n') + '\n');
  await s.browser.close();
})().catch(e => { console.error(e); process.exit(1); });
