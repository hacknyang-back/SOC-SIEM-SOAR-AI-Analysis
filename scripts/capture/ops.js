// 에이전트 한 대를 대상으로 한 실제 관제·대응 흐름을 화면에서 끝까지 실행한다. actions.js가 부른다.
//   대상: 기본은 db2(agent 001, SSH). `actions.js ops <폴더> win`이면 Windows(agent 002, SMB 445 — smb_fail.py, 대상에 445 허용 규칙 필요)
//   공격 흉내: 이 VM의 임시 보조 주소(192.168.111.156)에서 대상으로 없는 계정 로그인 실패 → 경보 → 사건
//   분석가(s2-check, 승인 권한 없음)가 조사·AI 분석·차단 요청·억제 요청, 승인자(soc-verify)가 승인
//   차단은 180초 뒤 자동 해제된다. 관리 주소(192.168.111.155)와 Manager(000)는 대상이 아니다. 끝나면 보조 주소를 지운다.
const net = require('net');
const crypto = require('crypto');
const { session, base } = require('./lib');
const MGMT = '192.168.111.155', SRC = '192.168.111.156', IFACE = 'ens32', ANALYST = 's2-check';
// fail: 로그인 실패 한 건의 규칙, detected: 사건이 생길 만큼 경보가 왔는가, arOk: 에이전트가 보낸 차단·해제 경보(독립 관측)
const TARGETS = {
  db2: { ip: '192.168.111.30', port: 22, agent: '001', name: 'db-02', fail: '5710', ar: ['651', '652'],
    detected: r => r.some(x => x.rule_id === '5712'), arOk: r => r.some(x => x.rule_id === '651') && r.some(x => x.rule_id === '652') },
  win: { ip: '192.168.111.130', port: 445, agent: '002', name: 'DESKTOP-EV2DGOM', fail: '60122', ar: ['657'],
    detected: r => r.some(x => x.rule_id === '60122' && x.n >= 5), arOk: r => r.some(x => x.rule_id === '657' && x.n >= 2) },
};
const T = TARGETS[process.argv[4] || 'db2'];
if (!T) throw new Error('대상은 db2 또는 win');
const canConnect = from => new Promise(res => {
  const s = net.connect({ host: T.ip, port: T.port, localAddress: from, timeout: 4000 });
  s.on('connect', () => { s.destroy(); res(true); }); s.on('timeout', () => { s.destroy(); res(false); }); s.on('error', () => res(false));
});

module.exports = async h => {
  const { press, submit, go, db, one, sh, sleep, finish, results, dialogs, TAG } = h;
  const note = (area, button, expect, ok, actual = '') => { results.push({ area, button, expect, ok: !!ok, actual: String(actual).slice(0, 220) }); console.log((ok ? '✓ ' : '✗ ') + area + ' › ' + button + ' — ' + expect + (ok ? '' : ' ⇒ ' + String(actual).slice(0, 160))); return !!ok; };
  const until = async (fn, sec) => { for (let i = 0; i < sec; i++) { const v = await fn(); if (v) return v; await sleep(1000); } return null; };
  const hms = () => new Date().toTimeString().slice(0, 8);
  const attack = n => {
    if (T.port === 445) return sh(__dirname + '/.venv/bin/python', [__dirname + '/smb_fail.py', T.ip, SRC, String(n)], { soft: true });
    for (let i = 0; i < n; i++) sh('ssh', ['-b', SRC, '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=5', '-o', 'LogLevel=ERROR', `hnsoc-s2-nouser@${T.ip}`, 'true'], { soft: true });
  };
  const alertsSince = t => db('events', "SELECT rule_id, count(*) n FROM events WHERE kind='alert' AND agent_id=? AND src_ip=? AND ts>=? GROUP BY 1", T.agent, SRC, t);

  // ---- 사전 확인 ----
  const agents = sh('sudo', ['-n', '/var/ossec/bin/agent_control', '-l']);
  if (!note('사전 확인', `${T.name} 에이전트`, `agent ${T.agent} Active`, new RegExp(`ID: ${T.agent}.*Active`).test(agents), agents.split('\n').find(l => l.includes('ID: ' + T.agent)) || '없음')) return finish('ops');
  const addrs = () => sh('ip', ['-4', '-o', 'addr', 'show', 'dev', IFACE]);
  if (!addrs().includes(SRC + '/') && sh('ping', ['-c', '1', '-W', '1', SRC], { soft: true }).includes('1 received')) { note('사전 확인', '보조 주소', SRC + ' 가 비어 있음', false, '다른 장비가 응답함 — 중단'); return finish('ops'); }
  if (!addrs().includes(SRC + '/')) sh('sudo', ['-n', 'ip', 'addr', 'add', SRC + '/24', 'dev', IFACE]);
  let s, a;
  try {
    note('사전 확인', '보조 주소', `${SRC} 추가, ${T.name}:${T.port} 연결`, await canConnect(SRC));
    note('사전 확인', '관리 주소', `${MGMT} → ${T.name}:${T.port} 연결`, await canConnect(MGMT));

    // ---- 실제 로그인 실패 → 경보 → 사건 ----
    const t0 = Date.now() - 5000;
    attack(8);
    const al = await until(async () => { const r = alertsSince(t0); return T.detected(r) ? r : null; }, 90);
    note('탐지', `${T.name} 로그인 실패 8회`, `경보 ${T.fail}이 ${T.name}에서 도착`, !!al, JSON.stringify(al || alertsSince(t0)));
    const inc = await until(() => one("SELECT id, title, status, severity, risk_score FROM incidents WHERE corr_key=? AND status!='closed' AND created>=?", 'ip:' + SRC, t0).id ? one("SELECT id, title, status, severity, risk_score FROM incidents WHERE corr_key=? AND status!='closed' AND created>=?", 'ip:' + SRC, t0) : null, 60);
    if (!note('탐지', '상관분석', '사건이 자동으로 만들어짐', !!inc, inc ? JSON.stringify(inc) : '60초 안에 사건 없음')) return finish('ops');
    const iid = inc.id;
    console.log(`  사건 #${iid} ${hms()}`);

    // ---- 계정 준비: 분석가(승인 권한 없음) ----
    s = await session();
    s.page.on('dialog', d => { dialogs.push(d.message()); d.accept(); });
    const urow = () => one('SELECT * FROM users WHERE username=?', ANALYST);
    const rowForm = op => `main tr:has(td b:text-is("${ANALYST}")) form:has(button[name=op][value=${op}])`;
    await go(s, '/settings');
    if (!urow().id) await submit(s, 'form:has(input[name=op][value=create])', { username: ANALYST, role: 'analyst' });
    if (urow().disabled) { await go(s, '/settings'); await press(s, '시스템 설정', '활성화', () => submit(s, rowForm('disable'), {}, 'button[name=op][value=disable]'), x => [['DB 활성', urow().disabled === 0, ''], ['감사 기록 user.disable', x.has('user.disable'), x.audit.map(v => v.action)]]); }
    await go(s, '/settings');
    await press(s, '시스템 설정', '저장(역할 analyst, 승인 권한 없음)', () => submit(s, rowForm('update'), { role: 'analyst', responder: false }, 'button[name=op][value=update]'), x => [['DB 역할 analyst·responder 0', urow().role === 'analyst' && urow().responder === 0, JSON.stringify({ r: urow().role, p: urow().responder })]]);
    await go(s, '/settings');
    await submit(s, rowForm('reset'), {}, 'button[name=op][value=reset]');
    const temp = await s.page.evaluate(() => { const c = document.querySelector('.flash.warn code'); return c ? c.innerText : ''; });
    const apw = 'S2o-' + crypto.randomBytes(12).toString('base64url') + '7!';
    const v = await session({ user: ANALYST, pw: temp });
    await v.page.goto(base + '/account/password');
    await submit(v, 'main form.stack.narrow', { current: temp, new: apw, again: apw });
    await v.browser.close();
    a = await session({ user: ANALYST, pw: apw });
    a.page.on('dialog', d => { dialogs.push(d.message()); d.accept(); });

    // ---- 분석가: 개요 → 사건 ----
    await go(a, '/');
    await press(a, '보안 개요', '지금 처리할 일 › 담당자 없는 사건', async () => { const [r] = await Promise.all([a.page.waitForNavigation(), a.page.locator('ul.todo a[href*="assignee=none"]').click()]); return r.status(); }, async x => [
      ['담당자 없는 사건 목록', /assignee=none/.test(x.page.url), x.page.url], ['방금 생긴 사건이 목록에 있음', await a.page.locator(`a.what[href="/incidents/${iid}"]`).count() === 1, '']]);
    await press(a, '사건 센터', '사건 문장 클릭', async () => { const [r] = await Promise.all([a.page.waitForNavigation(), a.page.locator(`a.what[href="/incidents/${iid}"]`).click()]); return r.status(); }, x => [
      ['사건 상세(개요 탭)', x.page.url === `/incidents/${iid}`, x.page.url], ['제목이 사람 말 문장', /로그인 실패|인증 실패/.test(x.page.text) && x.page.text.includes(SRC), ''],
      ['위험 점수 분해 카드', /룰 심각도|규칙 심각도/.test(x.page.text) && /공격 단계/.test(x.page.text), ''], ['권장 대응 목록', /권장 대응/.test(x.page.text), '']]);
    await press(a, '사건 상세', '담당자 지정(나)', () => submit(a, 'form:has(input[name=op][value=assign])', { assignee: ANALYST }), x => [['DB 담당자', one('SELECT assignee v FROM incidents WHERE id=?', iid).v === ANALYST, ''], ['감사 기록', x.has('incident.assign'), '']]);
    await press(a, '사건 상세', '상태 변경 → 조사 중', () => submit(a, 'form:has(input[name=op][value=status])', { status: 'investigating' }), x => [['DB 상태', one('SELECT status v FROM incidents WHERE id=?', iid).v === 'investigating', '']]);
    await go(a, `/incidents/${iid}?tab=evidence`);
    await press(a, '사건 상세·증거', '증거 행 클릭', async () => { await a.page.locator('tr[data-evidence] td.msg').first().click(); await a.page.waitForSelector('#drawer:not([hidden]) h2'); }, async () => { const t = await a.page.locator('#drawer-body').innerText(); return [[`${T.name}의 실제 로그`, t.includes(T.name) && t.includes(SRC), ''], ['해시 일치', /해시 일치/.test(t), '']]; });
    await a.page.keyboard.press('Escape');

    // ---- AI 분석(실제 요청) ----
    await go(a, `/incidents/${iid}?tab=ai`);
    let aid;
    await press(a, '사건 상세·AI', '이 사건 AI 분석 요청', () => submit(a, `form[action="/incidents/${iid}/analyze"]`), async x => {
      const r = await until(() => { const q = one('SELECT id, status, error, sent_evidence, invalid_refs, masked_count, duration_ms FROM ai_analyses WHERE incident_id=? ORDER BY id DESC LIMIT 1', iid); return ['done', 'ok', 'succeeded', 'failed', 'error', 'invalid'].includes(q.status) ? q : null; }, 150);
      aid = r && r.id;
      const st0 = one('SELECT status v FROM incidents WHERE id=?', iid).v;
      await go(a, `/incidents/${iid}?tab=ai`);
      const t = await a.page.locator('main').innerText();
      return [['요청 안내', /AI 분석을 요청/.test(x.page.flash), x.page.flash], ['감사 기록 ai.request', x.has('ai.request'), x.audit.map(v => v.action)],
        ['분석 완료', !!r && !r.error && !/fail|error/.test(r.status), r ? `${r.status} ${r.error || ''} ${r.duration_ms}ms` : '150초 안에 끝나지 않음'],
        ['보낸 증거 범위 밖 인용 없음', !!r && (!r.invalid_refs || r.invalid_refs === '[]'), r && r.invalid_refs], ['화면에 결과와 근거 버튼', await a.page.locator('main button.cite[data-evidence]').count() > 0, ''],
        ['"의견"으로 표시되고 사건 상태는 그대로', st0 === 'investigating' && /의견|AI/.test(t), st0]];
    });
    await press(a, '사건 상세·AI', '근거 번호 클릭', async () => { await a.page.locator('main button.cite[data-evidence]').first().click(); await a.page.waitForSelector('#drawer:not([hidden]) h2'); }, async () => [['그 증거가 서랍에 열림', /해시|E\d+|증거/.test(await a.page.locator('#drawer-body').innerText()), '']]);
    await a.page.keyboard.press('Escape');
    if (aid) await press(a, '사건 상세·AI', '평가 기록(채택)', () => submit(a, `form[action="/ai/analyses/${aid}/evaluate"]`, { verdict: 'adopt', human_classification: 'true_positive', evidence_fit: '4', notes: `${TAG} 근거 확인` }), x => [
      ['DB 평가', one('SELECT verdict v FROM ai_evaluations WHERE analysis_id=? ORDER BY id DESC LIMIT 1', aid).v === 'adopt', ''], ['감사 기록 ai.evaluate', x.has('ai.evaluate'), ''], ['화면에 평가 표시', /평가를 기록/.test(x.page.flash), x.page.flash]]);

    // ---- 차단 요청(분석가) → 승인(승인자) → 실제 차단 → 자동 해제 ----
    await go(a, `/incidents/${iid}`);
    await press(a, '사건 상세', '권장 플레이북 준비', async () => { const [r] = await Promise.all([a.page.waitForNavigation(), a.page.locator('a.btn.primary[href*="tab=response"]').first().click()]); return r.status(); }, async x => {
      const f = await a.page.evaluate(() => { const q = n => (document.querySelector(`form[action="/runs"] [name=${n}]`) || {}).value; return { pb: q('playbook'), agent: q('agent_id'), ip: q('src_ip'), has000: !!document.querySelector('form[action="/runs"] [name=agent_id] option[value="000"]') }; });
      return [['대응 탭, 대상이 채워짐', f.pb === 'pb-block-ip' && f.agent === T.agent && f.ip === SRC, JSON.stringify(f)], ['Manager(000)는 선택 목록에 없음', !f.has000, '']];
    });
    let rid;
    await press(a, '사건 상세·대응', `플레이북 실행 요청(차단, ${T.name})`, () => submit(a, 'form[action="/runs"]'), async x => {
      rid = Number((x.page.url.match(/\/runs\/(\d+)/) || [])[1]);
      const st = await until(() => one('SELECT status v FROM playbook_runs WHERE id=?', rid || 0).v === 'waiting_approval', 20);
      await go(a, `/runs/${rid}`);
      return [['승인 대기', !!st, one('SELECT status v FROM playbook_runs WHERE id=?', rid || 0).v], ['분석가 화면에는 승인 버튼이 없고 안내가 있음', await a.page.locator('form[action$="/approve"]').count() === 0 && /승인을 기다리고/.test(await a.page.locator('main').innerText()), ''],
        ['승인 전에는 차단되지 않음', await canConnect(SRC), ''], ['감사 기록 soar.request', x.has('soar.request'), '']];
    });
    await press(a, '대응 실행', '승인 직접 요청(권한 없는 분석가)', async () => (a.st = await a.page.evaluate(async id => { const b = new URLSearchParams({ hash: 'x', _csrf: document.querySelector('meta[name=csrf]').content }); return (await fetch(`/runs/${id}/approve`, { method: 'POST', body: b })).status; }, rid)), x => [
      ['403', a.st === 403, a.st], ['감사 기록 denied', x.has('denied'), x.audit.map(v => v.action)], ['여전히 승인 대기', one('SELECT status v FROM playbook_runs WHERE id=?', rid).v === 'waiting_approval', '']]);
    await go(s, '/');
    await press(s, '보안 개요', '지금 처리할 일 › 승인을 기다리는 대응', async () => { const [r] = await Promise.all([s.page.waitForNavigation(), s.page.locator('ul.todo a[href*="waiting_approval"]').click()]); return r.status(); }, async x => [
      ['승인 대기 목록에 이 실행', await s.page.locator(`main a[href="/runs/${rid}"]`).count() > 0, x.page.url]]);
    await press(s, '대응 실행 목록', '실행 번호 클릭', async () => { const [r] = await Promise.all([s.page.waitForNavigation(), s.page.locator(`main a[href="/runs/${rid}"]`).first().click()]); return r.status(); }, async x => [
      ['승인 요청 내용(대상·영향·되돌리기)', x.page.text.includes(SRC) && (x.page.text.includes(T.name) || x.page.text.includes(T.agent)) && /승인 요청/.test(x.page.text), '']]);
    const tApprove = Date.now();
    await press(s, '대응 실행', '승인', () => submit(s, 'form[action$="/approve"]', { reason: `${TAG} ${T.name} 실제 차단` }), async x => {
      const blocked = await until(async () => !(await canConnect(SRC)), 40);
      const mgmt = await canConnect(MGMT);
      const r = one('SELECT status, approved_by FROM playbook_runs WHERE id=?', rid);
      const st = await until(() => one('SELECT status v FROM incidents WHERE id=?', iid).v === 'contained', 30);
      return [['확인 창이 뜸', dialogs.some(d => /승인하고 실행/.test(d)), dialogs.slice(-1)[0]], ['승인자 기록(요청자와 다름)', r.approved_by === 'soc-verify' && one('SELECT requested_by v FROM playbook_runs WHERE id=?', rid).v === ANALYST, JSON.stringify(r)],
        [`실제 차단: ${SRC} → ${T.name}:${T.port} 연결 안 됨`, !!blocked, `승인 뒤 ${Math.round((Date.now() - tApprove) / 1000)}초`], [`관리 주소 ${MGMT} → ${T.name}:${T.port} 는 계속 연결됨`, mgmt, ''],
        ['사건 상태 차단됨(contained)', !!st, one('SELECT status v FROM incidents WHERE id=?', iid).v], ['감사 기록 soar.approve', x.has('soar.approve'), x.audit.map(v => v.action)]];
    });
    console.log(`  차단 확인 ${hms()} — 자동 해제(180초) 대기`);
    await go(s, `/runs/${rid}`);
    await press(s, '대응 실행', '(자동 해제 대기 중 화면)', async () => { s.txt0 = await s.page.locator('main').innerText(); }, async () => [['실행 중 안내와 단계 상태', /실행 중|검증|running|verifying/.test(s.txt0), ''],
      await (async () => { const ok = !!(await until(async () => /성공|succeeded/.test(await s.page.locator('main ol.flow li').last().innerText().catch(() => '')), 240));
        return ['새로 고치지 않아도 상태가 갱신됨', ok, ok ? '' : '화면이 스스로 갱신되지 않음']; })()]);
    const fin = await until(() => { const r = one('SELECT status, error FROM playbook_runs WHERE id=?', rid); return ['succeeded', 'failed', 'cancelled'].includes(r.status) ? r : null; }, 120);
    const steps = db('soc', 'SELECT step_id, status FROM run_steps WHERE run_id=? ORDER BY idx', rid);
    note('대응 실행', '자동 해제', '플레이북이 해제까지 확인하고 성공으로 끝남', fin && fin.status === 'succeeded', fin ? `${fin.status} ${fin.error || ''}` : '끝나지 않음');
    note('대응 실행', '자동 해제', `${SRC} → ${T.name}:${T.port} 다시 연결됨`, await until(() => canConnect(SRC), 30));
    note('대응 실행', '단계 이력', '모든 단계 성공', steps.length >= 5 && steps.every(x => x.status === 'succeeded'), JSON.stringify(steps));
    const ar = db('events', "SELECT rule_id, count(*) n FROM events WHERE kind='alert' AND agent_id=? AND rule_id IN ('651','652','657') AND raw LIKE ? AND ts>=? GROUP BY 1", T.agent, `%"${SRC}"%`, tApprove - 5000);
    note('대응 실행', '독립 관측', `${T.name}가 보낸 차단·해제 경보(규칙 ${T.ar.join('·')})`, T.arOk(ar), JSON.stringify(ar));
    await go(s, `/runs/${rid}`);
    note('대응 실행', '실행 화면', '검증 결과·승인자·종료 시각 표시', await s.page.locator('main').innerText().then(t => /soc-verify/.test(t) && /651|657|차단/.test(t) && /652|657|해제/.test(t)));

    // ---- 억제 규칙: 분석가가 만들고(승인 대기) 승인자가 승인 → 실제 효과 → 중지 ----
    await go(a, `/alerts?status=all&range=24h&agent=${T.agent}`);
    await press(a, '경보 센터(묶음)', `억제…(${T.name} 로그인 실패)`, async () => { const [r] = await Promise.all([a.page.waitForNavigation(), a.page.locator(`main table a[href^="/suppressions?"][href*="rule_id=${T.fail}"]`).first().click()]); return r.status(); }, async x => [
      [`규칙 ${T.fail}·자산 ${T.agent}가 채워짐`, await a.page.evaluate(t => document.querySelector('form[action="/suppressions"] [name=rule_id]').value === t.fail && document.querySelector('form[action="/suppressions"] [name=agent_id]').value === t.agent, { fail: T.fail, agent: T.agent }), x.page.url]]);
    let sid;
    await press(a, '경보 튜닝·억제', '억제 규칙 만들기(분석가)', () => submit(a, 'form[action="/suppressions"]', { name: `${TAG} ${T.name} 시험 계정 로그인 실패`, src_ip: SRC, reason: `${TAG} 화면 점검: 시험 출발지`, days: '1' }), x => {
      const r = one('SELECT * FROM suppressions WHERE name LIKE ? ORDER BY id DESC LIMIT 1', TAG + '%'); sid = r.id;
      return [['DB 생성(승인 전)', !!sid && r.approved_by === null && r.enabled === 1, JSON.stringify({ id: r.id, ap: r.approved_by })], ['"승인 후 적용" 안내', /승인/.test(x.page.flash), x.page.flash], ['감사 기록 suppression.create', x.has('suppression.create'), '']];
    });
    await press(a, '경보 튜닝·억제', '승인(분석가가 직접 요청)', async () => (a.st = await a.page.evaluate(async id => { const b = new URLSearchParams({ _csrf: document.querySelector('meta[name=csrf]').content }); return (await fetch(`/suppressions/${id}/approve`, { method: 'POST', body: b })).status; }, sid)), () => [['403', a.st === 403, a.st], ['DB 승인 전 그대로', one('SELECT approved_by v FROM suppressions WHERE id=?', sid).v === null, '']]);
    await go(s, '/suppressions');
    await press(s, '경보 튜닝·억제', '승인', () => submit(s, `form[action="/suppressions/${sid}/approve"]`), x => [['DB 승인자', one('SELECT approved_by v FROM suppressions WHERE id=?', sid).v === 'soc-verify', ''], ['감사 기록 suppression.approve', x.has('suppression.approve'), ''], ['화면에 적용 중 표시', /soc-verify/.test(x.page.text), '']]);
    const t1 = Date.now() - 5000, incBefore = one('SELECT count(*) n FROM incidents').n;
    attack(8);
    const al2 = await until(async () => { const r = alertsSince(t1); return r.some(x => x.rule_id === T.fail) ? r : null; }, 90);
    await sleep(20000);   // 상관분석 주기를 넘겨 기다린다
    const sup = db('events', "SELECT uid FROM events WHERE kind='alert' AND agent_id=? AND src_ip=? AND rule_id=? AND ts>=?", T.agent, SRC, T.fail, t1).map(r => r.uid);
    const marked = sup.filter(u => one('SELECT suppressed_by v FROM alert_state WHERE uid=?', u).v === sid).length;
    note('경보 튜닝·억제', '실제 효과', `새 ${T.fail} 경보가 도착했고 모두 억제로 표시됨`, !!al2 && sup.length > 0 && marked === sup.length, `도착 ${sup.length}, 억제 ${marked}`);
    note('경보 튜닝·억제', '실제 효과', '적중 횟수 증가', one('SELECT hits v FROM suppressions WHERE id=?', sid).v >= sup.length && sup.length > 0, one('SELECT hits v FROM suppressions WHERE id=?', sid).v);
    await go(s, `/alerts?status=suppressed&range=1h&view=list&agent=${T.agent}`);
    note('경보 센터', '억제됨 탭', '억제된 경보가 그 탭에 보임', await s.page.locator('tr[data-uid]').count() >= sup.length && sup.length > 0, await s.page.locator('tr[data-uid]').count());
    await go(s, `/alerts?status=new&range=1h&view=list&agent=${T.agent}&rule=${T.fail}`);
    note('경보 센터', '신규 탭', `억제된 ${T.fail}은 신규 목록에 없음`, await s.page.evaluate(u => !u.some(x => document.querySelector(`tr[data-uid="${x}"]`)), sup), '');
    await go(s, '/suppressions');
    await press(s, '경보 튜닝·억제', '중지', () => submit(s, `form[action="/suppressions/${sid}/disable"]`), x => [['DB 중지', one('SELECT enabled v FROM suppressions WHERE id=?', sid).v === 0, ''], ['감사 기록 suppression.disable', x.has('suppression.disable'), '']]);

    // ---- 종결 → 보고서 ----
    await go(a, `/incidents/${iid}`);
    await press(a, '사건 상세', '상태 변경 → 종료(정탐, 사유)', () => submit(a, 'form:has(input[name=op][value=status])', { status: 'closed', classification: 'true_positive', reason: `${TAG} ${T.name} 대상 로그인 무차별 대입, 출발지 차단·자동 해제 확인` }), x => {
      const r = one('SELECT status, classification, closed_at FROM incidents WHERE id=?', iid);
      return [['DB 종료·분류', r.status === 'closed' && r.classification === 'true_positive' && r.closed_at > 0, JSON.stringify(r)], ['감사 기록 incident.status', x.has('incident.status'), ''], ['화면에 종료·사유', /종료/.test(x.page.text) && x.page.text.includes('자동 해제 확인'), '']];
    });
    for (const [fmt, type] of [['html', 'text/html'], ['md', 'text/']]) await press(a, '사건 상세', `사건 보고서 ${fmt}`, async () => (a.rep = await a.page.evaluate(u => fetch(u).then(async r => ({ st: r.status, ct: r.headers.get('content-type'), body: await r.text() })), `/incidents/${iid}/report.${fmt}`)).st, x => [
      ['HTTP 200', a.rep.st === 200 && (a.rep.ct || '').includes(type), `${a.rep.st} ${a.rep.ct}`], ['대응 실행·승인자·AI 분석·종료 사유가 들어 있음', a.rep.body.includes('pb-block-ip') && a.rep.body.includes('soc-verify') && /AI/.test(a.rep.body) && a.rep.body.includes('자동 해제 확인'), ''],
      ['HTML 엔티티가 글자로 새지 않음', fmt === 'html' || !/&#39;|&#34;|&quot;/.test(a.rep.body), fmt === 'html' ? '' : (a.rep.body.match(/.{0,30}&(#39|#34|quot);.{0,20}/) || [''])[0]], ['감사 기록 report.export', x.has('report.export'), '']]);
    await press(a, '사건 상세·증거', '증거 원본 내보내기 (JSON)', async () => (a.rep = await a.page.evaluate(u => fetch(u).then(async r => ({ st: r.status, body: await r.text() })), `/incidents/${iid}/evidence.json`)).st, x => [
      ['HTTP 200, 증거 수 일치', a.rep.st === 200 && (a.rep.body.match(/"event_uid"/g) || []).length === one('SELECT count(*) n FROM evidence WHERE incident_id=?', iid).n, a.rep.st], ['감사 기록 evidence.export', x.has('evidence.export'), '']]);
    await go(s, '/audit?range=1h');
    note('감사 로그', '화면', '이번 흐름의 기록(요청·승인·억제·종료)이 화면에 보임', await s.page.locator('main').innerText().then(t => ['soar.request', 'soar.approve', 'suppression.approve', 'incident.status'].every(k => t.includes(k))));
    note('정리', '사건 수', '억제 중 새 사건이 생기지 않음', one('SELECT count(*) n FROM incidents').n === incBefore, `${incBefore} → ${one('SELECT count(*) n FROM incidents').n}`);

    // ---- 정리: 분석가 계정 비활성화 ----
    await go(s, '/settings');
    await submit(s, rowForm('disable'), {}, 'button[name=op][value=disable]');
    note('정리', '분석가 계정', `${ANALYST} 비활성화`, urow().disabled === 1);
  } finally {
    sh('sudo', ['-n', 'ip', 'addr', 'del', SRC + '/24', 'dev', IFACE], { soft: true });
    note('정리', '보조 주소', `${SRC} 제거`, !addrs().includes(SRC + '/'), addrs().trim().replace(/\s+/g, ' ').slice(0, 120));
    for (const x of [s, a]) if (x) await x.browser.close().catch(() => {});
  }
  return finish('ops');
};
