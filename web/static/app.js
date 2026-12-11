// HackNyang SOC — 최소 JS: 이벤트 상세 서랍, 실시간 모니터. 프레임워크·빌드 없음.
(function () {
  const $ = (s, el) => (el || document).querySelector(s);
  const csrf = ($('meta[name=csrf]') || {}).content;
  const drawer = $('#drawer'), body = $('#drawer-body');
  const el = (tag, attrs, ...kids) => {
    const n = document.createElement(tag);
    for (const k in attrs || {}) attrs[k] != null && n.setAttribute(k, attrs[k]);
    kids.flat().forEach(k => k != null && k !== false && n.append(k));
    return n;
  };
  const fmt = ms => ms ? new Date(ms).toLocaleString('sv-SE', { timeZone: document.body.dataset.tz || undefined }) : '-';

  async function openEvent(uid, evidence, original) {
    const url = (evidence ? '/api/evidence/' + evidence : '/api/events/' + encodeURIComponent(uid)) + (original ? '?original=1' : '');
    const r = await fetch(url);
    const d = await r.json();
    body.replaceChildren();
    if (!r.ok) { body.append(el('p', { class: 'err' }, d.error || 'error')); drawer.hidden = false; return; }
    const pv = (label, key, val) => val ? el('a', { class: 'btn', href: '/explorer?' + new URLSearchParams({ [key]: val, range: '24h' }) }, label + ' ' + val) : null;
    body.append(
      el('h2', {}, d.say || d.rule_desc || (d.kind === 'alert' ? '경보' : '규칙이 붙지 않은 이벤트')),
      el('p', { class: 'meta' }, evidence ? `증거 E${d.evidence_id} · ` : '', d.kind === 'alert' ? '경보' : '이벤트',
        d.rule_id ? [' · ', el('span', { class: 'mono' }, `rule ${d.rule_id}`), ` · level ${d.rule_level}`] : null,
        d.say && d.rule_desc ? ' · ' + d.rule_desc : null),
      evidence ? el('p', {}, el('span', { class: 'lab ' + (d.integrity_ok ? 'ok' : 'failed') }, d.integrity_ok ? '해시 일치' : '해시 불일치'), ' SHA-256 ', el('code', {}, d.sha256)) : '',
      el('p', { class: 'hint' }, original ? '보호된 원본을 보고 있습니다(조회가 감사 로그에 기록됨).' : `마스킹 사본 (가려진 항목 ${d.masked}건). `,
        original ? null : el('button', { 'data-original': evidence ? 'e' + evidence : uid }, '마스킹 없이 보기')),
      el('dl', { class: 'kv' },
        ...[['Manager 처리 시각', fmt(d.ts)], ['원본 발생 시각(원문)', d.orig_ts], ['SOC 반입 시각', fmt(d.ingested_at)],
            ['자산', `${d.agent_name || '-'} (${d.agent_id || '-'})`], ['출발지 → 목적지', `${d.src_ip || '-'} → ${d.dst_ip || '-'}`],
            ['사용자', d.user], ['디코더 / 프로그램', `${d.decoder || '-'} / ${d.program || '-'}`], ['위치(location)', d.location],
            ['MITRE', d.mitre ? (d.mitre.id || []).map((id, i) => `${id} ${(d.mitre.technique || [])[i] || ''}`).join(', ') : null],
            ['uid', d.uid], evidence ? ['연결 메모', d.note] : null].filter(Boolean).flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v || '-')])),
      el('div', { class: 'pivots' }, pv('자산', 'agent', d.agent_id), pv('IP', 'ip', d.src_ip), pv('사용자', 'user', d.user), pv('규칙', 'rule', d.rule_id),
        d.kind === 'alert' ? (d.related_event ? el('button', { 'data-uid': d.related_event, class: 'btn' }, '원본 이벤트(archives) 보기')
          : el('span', { class: 'lab warn' }, '원본 이벤트 연결 불확실')) : null),
      el('details', { class: 'raw' }, el('summary', {}, '원본 로그 보기'),
        el('h3', {}, '메시지 (full_log)'), el('pre', {}, d.message || '-'),
        el('h3', {}, '원본 Wazuh JSON'), el('pre', {}, JSON.stringify(d.raw, null, 2))));
    const slot = $('#drawer-actions-tpl');
    if (slot) { const f = slot.content.cloneNode(true); f.querySelectorAll('[name=uid]').forEach(i => i.value = d.uid); body.append(f); }
    drawer.hidden = false;
    $('.close', drawer).focus();
  }

  document.addEventListener('click', e => {
    if (e.target.closest('[data-close]')) { drawer.hidden = true; return; }
    const o = e.target.closest('[data-original]');
    if (o) { const v = o.dataset.original; v[0] === 'e' && /^e\d+$/.test(v) ? openEvent(null, v.slice(1), true) : openEvent(v, null, true); return; }
    const c = e.target.closest('[data-evidence]');
    if (c && !e.target.closest('a, input')) { openEvent(null, c.dataset.evidence); return; }
    if (e.target.closest('a, button:not([data-uid]), input, select, label')) return;
    const t = e.target.closest('[data-uid]');
    if (t) { document.querySelectorAll('tr.sel').forEach(x => x.classList.remove('sel')); t.classList.add('sel'); openEvent(t.dataset.uid); }
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && drawer && !drawer.hidden) drawer.hidden = true;
    if (e.key === 'Enter' && e.target.matches('tr[data-uid]')) openEvent(e.target.dataset.uid);
  });
  document.addEventListener('submit', e => {
    const msg = e.target.dataset.confirm;
    if (msg && !confirm(msg)) e.preventDefault();
  });

  // 실시간 이벤트 모니터: 주기 조회 + 일시정지
  const live = $('#live');
  if (live) {
    let paused = false, last = 0;
    const tbody = $('tbody', live), stat = $('#live-stat'), btn = $('#live-pause');
    btn.addEventListener('click', () => { paused = !paused; btn.textContent = paused ? btn.dataset.resume : btn.dataset.pause; });
    async function tick() {
      if (!paused && !document.hidden) {
        try {
          const q = new URLSearchParams(new FormData($('#live-form'))); q.set('after', last);
          const d = await (await fetch('/api/live?' + q)).json();
          for (const r of d.rows) {
            tbody.prepend(el('tr', { 'data-uid': r.uid, tabindex: 0 }, el('td', { class: 'num' }, fmt(r.ts)),
              el('td', {}, el('span', { class: 'kind ' + r.kind }, r.kind === 'alert' ? '경보' : '이벤트')),
              el('td', {}, r.rule_level != null && r.rule_id ? el('span', { class: 'sev ' + r.sev }, r.rule_level) : ''),
              el('td', {}, r.agent_name || ''), el('td', { class: 'msg' }, el('code', {}, (r.rule_desc ? r.rule_id + ' ' + r.rule_desc + ' — ' : '') + (r.message || '')))));
          }
          while (tbody.children.length > 300) tbody.lastChild.remove();
          last = d.last;
          stat.textContent = `반입 지연 ${d.lag_s == null ? '-' : d.lag_s + '초'} · 미처리 ${d.lag_bytes} B · ${new Date().toLocaleTimeString()}`;
        } catch (err) { stat.textContent = '조회 실패: ' + err; }
      }
      setTimeout(tick, 3000);
    }
    $('#live-form').addEventListener('change', () => { last = 0; tbody.replaceChildren(); });
    tick();
  }
  window.hnsoc = { csrf };
})();
