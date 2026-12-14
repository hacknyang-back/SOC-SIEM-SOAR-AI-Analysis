// STEP 05 보안 검사: 설치된 콘솔을 공격자 입장에서 실제로 호출한다(브라우저 없이 HTTP 요청, xss 단계만 브라우저).
//   scripts/capture/run.sh step05.js <출력 폴더> [a,b,c…]     (기본은 전부. 결과: step05-results.tsv)
//   authz 역할별 경로 권한 / sess 세션 / csrf / login 로그인 제한 / tls 헤더·TLS
// 바꾸는 것: 시험 계정 s5-viewer·s5-analyst·s5-responder(끝에 비활성화, 'off' 단계). 비밀번호·토큰 값은 찍지 않는다.
const fs = require('fs');
const tls = require('tls');
const https = require('https');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { base } = require('./lib');
const out = process.argv[2];
const only = (process.argv[3] || 'authz,sess,csrf,login,tls,off').split(',');
const ROOT = __dirname + '/../..';
const U = new URL(base);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const sh = (cmd, args, soft) => { try { return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 29 }); } catch (e) { if (soft) return ''; throw e; } };
const db = (name, sql, ...p) => JSON.parse(sh('sudo', ['-n', 'python3', __dirname + '/dbq.py', name, sql, ...p.map(String)]));
const one = (sql, ...p) => db('soc', sql, ...p)[0] || {};
const results = [];
const note = (area, what, ok, actual = '') => { results.push([ok ? 'PASS' : 'FAIL', area, what, String(actual).slice(0, 300)]); console.log(`${ok ? '✓' : '✗'} ${area} › ${what}${actual === '' ? '' : ' ⇒ ' + String(actual).slice(0, 300)}`); };

// ---- HTTP: 콘솔 인증서를 설치본의 자체 CA로 검증한다(검증을 끄지 않는다). 시작할 때 공개키 고정값과도 한 번 대조한다 ----
const ca = execFileSync('sudo', ['-n', 'cat', '/etc/hacknyang-soc/tls/ca.crt']);
const agent = new https.Agent({ ca, keepAlive: true });
const pinOk = () => new Promise((res, rej) => {
  const s = tls.connect({ host: U.hostname, port: U.port, ca }, () => {
    const got = crypto.createHash('sha256').update(s.getPeerCertificate().pubkey).digest('base64');
    s.destroy(); res(got === process.env.HNSOC_SPKI);
  });
  s.on('error', rej);
});
function req(method, path, { cookie, form, json, headers = {}, host = U.hostname, localAddress } = {}) {
  return new Promise((res, rej) => {
    const body = form ? new URLSearchParams(form).toString() : json !== undefined ? JSON.stringify(json) : null;
    const h = { ...headers };
    if (cookie) h.cookie = cookie;
    if (body !== null) { h['content-type'] = h['content-type'] || (form ? 'application/x-www-form-urlencoded' : 'application/json'); h['content-length'] = Buffer.byteLength(body); }
    const r = https.request({ host, port: U.port, method, path, headers: h, agent: localAddress ? new https.Agent({ ca }) : agent, localAddress }, resp => {
      const chunks = [];
      resp.on('data', c => chunks.push(c));
      resp.on('end', () => res({ status: resp.statusCode, headers: resp.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    r.on('error', rej);
    r.setTimeout(30000, () => r.destroy(new Error('timeout ' + method + ' ' + path)));
    if (body !== null) r.write(body);
    r.end();
  });
}
const cookieOf = r => ((r.headers['set-cookie'] || []).find(c => c.startsWith('hnsoc_session=')) || '').split(';')[0];
async function login(username, password, opt = {}) {
  const r = await req('POST', '/login', { form: { username, password }, ...opt });
  const cookie = cookieOf(r);
  if (r.status !== 303 || !cookie) return { status: r.status, raw: r };
  const page = await req('GET', '/account/password', { cookie, ...opt });
  return { status: 303, cookie, csrf: (page.body.match(/<meta name="csrf" content="([^"]+)"/) || [])[1], raw: r, username };
}
const post = (s, path, form = {}, opt = {}) => req('POST', path, { cookie: s.cookie, form: { _csrf: s.csrf, ...form }, ...opt });
const get = (s, path, opt = {}) => req('GET', path, { cookie: s && s.cookie, ...opt });

// ---- 시험 계정: 관리자 화면 경로로 만들고(이미 있으면 켜고 비밀번호 초기화) 첫 로그인에서 비밀번호를 바꾼다 ----
const ACCTS = { 's5-viewer': ['viewer', ''], 's5-analyst': ['analyst', ''], 's5-responder': ['analyst', '1'] };
const pws = {};
async function account(admin, name) {
  const [role, responder] = ACCTS[name];
  let u = one('SELECT id, disabled FROM users WHERE username=?', name), r;
  if (!u.id) r = await post(admin, '/settings/users', { op: 'create', username: name, role, responder });
  else {
    if (u.disabled) await post(admin, '/settings/users', { op: 'disable', id: u.id });
    await post(admin, '/settings/users', { op: 'update', id: u.id, role, responder });
    r = await post(admin, '/settings/users', { op: 'reset', id: u.id });
  }
  const temp = (r.body.match(/<code>([^<]+)<\/code>/) || [])[1];
  if (!temp) throw new Error(`${name}: 임시 비밀번호를 받지 못함 (${r.status})`);
  const first = await login(name, temp.replace(/&#39;/g, "'").replace(/&amp;/g, '&'));
  pws[name] = crypto.randomBytes(15).toString('base64url') + '!7a';
  const ch = await post(first, '/account/password', { current: temp, new: pws[name], again: pws[name] });
  if (ch.status !== 303) throw new Error(`${name}: 비밀번호 변경 실패 (${ch.status})`);
  return login(name, pws[name]);
}

// ---- 경로 목록: 소스에서 읽는다(경로가 늘면 점검도 따라 늘도록) ----
function routes() {
  const files = ['soc/web.py', ...fs.readdirSync(ROOT + '/soc/routes').filter(f => f.endsWith('.py')).map(f => 'soc/routes/' + f)];
  const list = [];
  for (const f of files) {
    const src = fs.readFileSync(`${ROOT}/${f}`, 'utf8');
    for (const m of src.matchAll(/@(?:router|app)\.(get|post)\("([^"]+)"[^\n]*\n(?:async )?def \w+\(([^\n]*)/g)) {
      const n = m[3].match(/need\(("?)(\w*)\1\)/);
      list.push({ method: m[1].toUpperCase(), path: m[2], perm: n ? (n[2] || 'read') : null });
    }
  }
  return list;
}
const RANK = { viewer: 0, analyst: 1, admin: 2 }, NEEDS = { read: 0, triage: 1, respond: 1, admin: 2 };
// 바뀌면 안 되는 것의 지문: 감사·세션을 뺀 모든 표의 내용 해시(값은 찍지 않는다)
const fingerprint = () => {
  // corr_cursor는 상관분석이 10초마다 옮기는 읽기 위치라 뺀다
  const cols = { users: 'id, username, role, responder, disabled, must_change, pw_hash', settings: "* FROM settings WHERE key!='corr_cursor' --" };
  return db('soc', "SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('audit','sessions') ORDER BY 1")
    .map(t => t.name + ':' + crypto.createHash('sha256').update(sh('sudo', ['-n', 'python3', __dirname + '/dbq.py', 'soc', `SELECT ${cols[t.name] || '*'} FROM ${t.name}`.replace(/--.*/, '')])).digest('hex').slice(0, 12));
};
const changed = (a, b) => a.filter((x, i) => x !== b[i]).map(x => x.split(':')[0]).join(',');

const steps = {
  async authz(S) {
    const list = routes();
    note('권한', '소스에서 읽은 경로 수', list.length >= 70, list.length);
    const open = list.filter(r => !r.perm).map(r => `${r.method} ${r.path}`);
    note('권한', '세션 검사 없는 경로는 로그인 두 개뿐', open.join(',') === 'GET /login,POST /login', open.join(', '));
    const ids = {
      iid: one("SELECT id FROM incidents WHERE status!='closed' ORDER BY id DESC LIMIT 1").id, rid: one('SELECT max(id) id FROM playbook_runs').id,
      aid: one('SELECT max(id) id FROM ai_analyses').id, eid: one('SELECT max(id) id FROM evidence').id,
      uid: db('events', "SELECT uid FROM events WHERE kind='alert' ORDER BY ts DESC LIMIT 1")[0].uid,
      sid: one('SELECT max(id) id FROM suppressions').id || 1, wid: one('SELECT max(id) id FROM watchlist').id || 1,
      cid: one('SELECT max(id) id FROM connectors').id || 1, agent_id: '001', fmt: 'md',
    };
    const fill = (r, op) => r.path.replace(/\{(\w+)\}/g, (_, k) => k === 'op' ? op : ids[k]);
    const OPS = { '/runs/{rid}/{op}': ['approve', 'reject', 'cancel'], '/suppressions/{sid}/{op}': ['approve', 'disable'], '/integrations/connectors/{cid}/{op}': ['test', 'delete', 'toggle'] };
    const targets = list.filter(r => r.perm).flatMap(r => (OPS[r.path] || ['x']).map(op => ({ ...r, url: fill(r, op) })));

    // 1) 비로그인: 화면은 /login으로, /api는 401. 본문에 자료가 실려 나오지 않는다.
    const before = fingerprint();
    const bad = [];
    for (const t of targets) {
      const r = await req(t.method, t.url, t.method === 'POST' ? { form: { status: 'closed', op: 'create', username: 's5-x', role: 'admin', name: 's5', reason: 's5', src_ip: '203.0.113.5' } } : {});
      const ok = t.url.startsWith('/api/') ? r.status === 401 && r.body.length < 200 : [302, 303, 307].includes(r.status) && r.headers.location === '/login' && r.body.length < 200;
      if (!ok) bad.push(`${t.method} ${t.url}=${r.status}`);
    }
    note('권한', `비로그인 요청 ${targets.length}건 모두 로그인으로 돌려보냄(/api는 401)`, bad.length === 0, bad.join(' '));

    // 2) 권한이 모자란 역할: 올바른 CSRF 토큰을 붙여도 403
    const denied0 = one("SELECT count(*) n FROM audit WHERE action='denied'").n;
    let n403 = 0;
    for (const role of ['viewer', 'analyst']) {
      const s = S[role], wrong = [];
      for (const t of targets.filter(t => NEEDS[t.perm] > RANK[role])) {
        const r = t.method === 'POST' ? await post(s, t.url, { status: 'closed', op: 'create', username: 's5-x', role: 'admin', name: 's5', reason: 's5', src_ip: '203.0.113.5', incident_id: ids.iid, playbook: 'pb-block-ip' }) : await get(s, t.url);
        if (r.status === 403) n403++; else wrong.push(`${t.method} ${t.url}=${r.status}`);
      }
      note('권한', `${role}: 권한 밖 경로는 올바른 CSRF 토큰으로도 403`, wrong.length === 0, wrong.join(' ') || `${targets.filter(t => NEEDS[t.perm] > RANK[role]).length}건`);
    }
    note('권한', '거부된 요청마다 감사 기록(denied)이 남음', one("SELECT count(*) n FROM audit WHERE action='denied'").n - denied0 === n403, `403 ${n403}건`);
    note('권한', '거부된 요청 뒤 감사·세션 외 모든 표의 내용이 그대로', changed(before, fingerprint()) === '', changed(before, fingerprint()));

    // 3) 허용된 역할의 GET은 실제로 열린다(권한 검사가 과하게 막지 않는지, 500이 없는지)
    for (const role of ['viewer', 'analyst', 'admin']) {
      const wrong = [];
      const mine = targets.filter(t => t.method === 'GET' && NEEDS[t.perm] <= RANK[role]);
      for (const t of mine) {
        const r = await get(S[role], t.url);
        if (r.status !== 200) wrong.push(`${t.url}=${r.status}`);
      }
      note('권한', `${role}: 허용된 화면·API ${mine.length}개가 200`, wrong.length === 0, wrong.join(' '));
    }

    // 4) 경로 안에서 따로 검사하는 권한: 원본 보기, 대응 승인
    for (const [what, url] of [['이벤트 원본 보기', `/api/events/${ids.uid}?original=1`], ['증거 원본 보기', `/api/evidence/${ids.eid}?original=1`]]) {
      const v = await get(S.viewer, url), a = await get(S.analyst, url);
      note('권한', `${what}: viewer 403, analyst 200`, v.status === 403 && a.status === 200, `${v.status}/${a.status}`);
    }
    const sec = one("SELECT id FROM evidence WHERE snapshot LIKE '%HNSOC-S4-MASK%' ORDER BY id DESC LIMIT 1").id;   // STEP 04가 넣은 가짜 비밀값이 든 증거
    const masked = sec ? await get(S.viewer, `/api/evidence/${sec}`) : { status: 0, body: '' };
    note('권한', 'viewer가 받는 증거는 마스킹 사본(가짜 비밀값 없음, masked ≥ 1)', masked.status === 200 && !/S4x[0-9a-f]{12}/.test(masked.body) && JSON.parse(masked.body).masked >= 1, `evidence ${sec}: ${masked.status}`);
    const pending = one("SELECT id, params_hash plan_hash FROM playbook_runs WHERE status='waiting_approval' ORDER BY id DESC LIMIT 1");
    const rid = pending.id || ids.rid;
    const r1 = await post(S.analyst, `/runs/${rid}/approve`, { hash: pending.plan_hash || 'x', reason: 's5' });
    note('권한', 'responder 플래그 없는 analyst의 대응 승인은 403', r1.status === 403, `run ${rid}: ${r1.status}`);
    const sup = await post(S.analyst, `/suppressions/${ids.sid}/approve`);
    note('권한', 'responder 플래그 없는 analyst의 억제 규칙 승인은 403', sup.status === 403, sup.status);
    const mid = fingerprint();
    // (4)의 앞에서 다시 찍는다: 그 사이 허용된 GET과 반입기가 바꾼 것을 빼고 본다
    note('권한', '원본 보기·승인 시도 뒤에도 표의 내용이 그대로', changed(before, mid) === '', changed(before, mid));
  },

  async off(S) {
    for (const name of Object.keys(ACCTS)) {
      const u = one('SELECT id, disabled FROM users WHERE username=?', name);
      if (u.id && !u.disabled) await post(S.admin, '/settings/users', { op: 'disable', id: u.id });
    }
    const left = db('soc', "SELECT username FROM users WHERE username LIKE 's5-%' AND disabled=0").length
      + db('soc', "SELECT s.user_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.username LIKE 's5-%'").length;
    note('정리', '시험 계정 3개 비활성화, 남은 세션 0', left === 0, left);
  },
};

(async () => {
  fs.mkdirSync(out, { recursive: true });
  if (!await pinOk()) throw new Error('콘솔 인증서가 고정값과 다름');
  const admin = await login(process.env.HNSOC_USER || 'soc-verify', process.env.HNSOC_VERIFY_PW);
  if (!admin.cookie) throw new Error('검증 계정 로그인 실패 ' + admin.status);
  const S = { admin };
  try {
    if (only.some(k => k !== 'off')) {
      S.viewer = await account(admin, 's5-viewer'); S.analyst = await account(admin, 's5-analyst'); S.responder = await account(admin, 's5-responder');
    }
    for (const k of only) {
      if (!steps[k]) throw new Error('모르는 단계: ' + k);
      console.log(`\n== ${k}`);
      await steps[k](S, pws);
    }
  } finally {
    fs.appendFileSync(`${out}/step05-results.tsv`, results.map(r => r.join('\t')).join('\n') + (results.length ? '\n' : ''));
    const fail = results.filter(r => r[0] === 'FAIL').length;
    console.log(`\n확인 ${results.length}건: 통과 ${results.length - fail}, 실패 ${fail}`);
  }
})().catch(e => { console.error('중단:', e.message); process.exit(1); });
