/* 样例核查入口前端（原生 JS，无外部依赖） */
'use strict';

(function () {
  const AUDIT_STATUS = {
    detected: { cls: 'detected', text: '已检出', icon: '✔' },
    missed: { cls: 'missed', text: '漏检', icon: '⚠' },
    undetermined: { cls: 'undetermined', text: '无法判定', icon: '?' },
    pending: { cls: 'pending', text: '等待运行结束', icon: '⏳' },
  };

  let catalog = null;
  let currentAudit = null;
  let selectedAuditId = '__current__';
  let auditHistoryCache = new Map();
  let sampleSig = '';
  let resultSig = '';

  const $ = (sel) => document.querySelector(sel);

  function escapeHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function toast(msg, kind) {
    if (window.gwToast) window.gwToast(msg, kind);
  }

  async function api(path, options) {
    const resp = await fetch(path, options);
    let body = null;
    try { body = await resp.json(); } catch (_) { /* 非 JSON */ }
    if (!resp.ok) {
      let detail = body && body.detail ? body.detail : `HTTP ${resp.status}`;
      if (Array.isArray(detail)) detail = detail.map((d) => d.msg || JSON.stringify(d)).join('；');
      else if (typeof detail !== 'string') detail = JSON.stringify(detail);
      throw new Error(detail);
    }
    return body;
  }

  function selectedBuiltinIds() {
    return Array.from(document.querySelectorAll('.audit-sample-check:checked'))
      .map((el) => el.value);
  }

  /* ---------------- 内置样例勾选 ---------------- */

  function renderSampleList() {
    const box = $('#audit-sample-list');
    if (!catalog) return;
    const sig = catalog.builtin_samples.map((s) => s.id + ':' + s.name).join('|');
    if (sig === sampleSig && box.children.length) return; // 保留用户勾选
    sampleSig = sig;
    const defaults = new Set(['disk-boundary', 'mem-boundary-warn', 'normal']);
    box.innerHTML = catalog.builtin_samples.map((s) => {
      const checked = defaults.has(s.id) || defaults.size === 0 ? 'checked' : '';
      return `<label class="audit-sample-item">
        <input type="checkbox" class="audit-sample-check" value="${escapeHtml(s.id)}" ${checked} />
        <span class="audit-sample-id">${escapeHtml(s.id)}</span>
        <span class="audit-sample-name">${escapeHtml(s.name)}</span>
      </label>`;
    }).join('');
    $('#audit-builtin-count').textContent = `（共 ${catalog.builtin_samples.length} 条，默认勾选边界相关样例）`;
    $('#audit-profile-label').textContent = catalog.profile_label || 'Debian 12';
    updateSelectionHint();
  }

  document.addEventListener('change', (e) => {
    if (e.target.classList && e.target.classList.contains('audit-sample-check')) updateSelectionHint();
  });

  function updateSelectionHint() {
    const n = selectedBuiltinIds().length;
    $('#btn-run-audit').textContent = n > 0
      ? `▶ 开始样例核查（${n} 条内置${customFilled() ? ' + 1 条补写' : ''}）`
      : (customFilled() ? '▶ 开始样例核查（1 条补写）' : '▶ 开始样例核查（Debian 12 编译 + 实跑）');
  }

  function customFilled() {
    const input = $('#audit-custom-input').value.trim();
    const out = $('#audit-custom-stdout').value.trim();
    const err = $('#audit-custom-stderr').value.trim();
    return input.length > 0 || out.length > 0 || err.length > 0;
  }

  /* ---------------- 发起核查 ---------------- */

  function collectCustomSample() {
    const input = $('#audit-custom-input').value;
    if (!input.trim()) return null;
    const stdout = $('#audit-custom-stdout').value.split('\n').map((s) => s.trim()).filter(Boolean);
    const stderr = $('#audit-custom-stderr').value.split('\n').map((s) => s.trim()).filter(Boolean);
    const rc = parseInt($('#audit-custom-rc').value || '0', 10);
    return {
      input,
      rc: Number.isFinite(rc) ? rc : 0,
      stdout_contains: stdout,
      stderr_contains: stderr,
    };
  }

  async function launchAudit(btn) {
    const sample_ids = selectedBuiltinIds();
    const custom_sample = collectCustomSample();
    if (!sample_ids.length && !custom_sample) {
      toast('请至少勾选一条内置样例，或补写一条样例', 'error');
      return;
    }
    if (custom_sample && !custom_sample.stdout_contains.length && !custom_sample.stderr_contains.length) {
      toast('补写样例至少要填写一个输出片段', 'error');
      return;
    }
    btn.disabled = true;
    try {
      const data = await api('/api/audits', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sample_ids, custom_sample }),
      });
      selectedAuditId = '__current__';
      $('#audit-select').value = '__current__';
      resultSig = '';
      toast(`核查轮次 ${data.audit.id} 已创建：${data.audit.sample_count} 条样例 × 稳定版 + 2 对照件，等待 Debian 12 工作器编译实跑`, 'success');
      await refresh(true);
    } catch (e) {
      toast('创建核查失败：' + e.message, 'error');
    } finally {
      btn.disabled = false;
      updateSelectionHint();
    }
  }

  $('#btn-run-audit').addEventListener('click', (e) => launchAudit(e.currentTarget));

  /* ---------------- 轮次下拉 ---------------- */

  function renderAuditSelect(audits, currentId) {
    const sel = $('#audit-select');
    const currentLabel = currentId ? `最新核查（实时）· ${currentId}` : '暂无核查';
    let html = `<option value="__current__">${escapeHtml(currentLabel)}</option>`;
    audits.forEach((a) => {
      const mark = a.status === 'done' ? '✔' : '⏳';
      const c = AUDIT_STATUS[a.conclusion] || { text: a.conclusion };
      html += `<option value="${escapeHtml(a.id)}">${mark} ${escapeHtml(a.id)} · ${a.sample_count} 样例 · ${escapeHtml(c.text)}</option>`;
    });
    if (sel.dataset.sig !== html) {
      const prev = sel.value || '__current__';
      sel.innerHTML = html;
      sel.dataset.sig = html;
      sel.value = prev === '__current__' || audits.some((a) => a.id === prev) ? prev : '__current__';
    }
    sel.value = selectedAuditId;
  }

  $('#audit-select').addEventListener('change', async (e) => {
    const v = e.target.value;
    resultSig = '';
    selectedAuditId = v;
    if (v !== '__current__' && !auditHistoryCache.has(v)) {
      try {
        const data = await api(`/api/audits/${encodeURIComponent(v)}`);
        auditHistoryCache.set(v, data.audit);
      } catch (err) {
        toast('加载核查轮次失败：' + err.message, 'error');
        selectedAuditId = '__current__';
        $('#audit-select').value = '__current__';
      }
    }
    renderAuditResult(getAuditToShow());
  });

  function getAuditToShow() {
    if (selectedAuditId === '__current__') return currentAudit;
    return auditHistoryCache.get(selectedAuditId) || null;
  }

  /* ---------------- 结果渲染 ---------------- */

  function auditBadge(audit) {
    const badge = $('#audit-badge');
    if (!audit) { badge.textContent = '暂无核查'; return; }
    const job = (audit.jobs || [])[0];
    const state = audit.status === 'done' ? '已结束' : '运行中';
    const jobTxt = job ? job.status : '—';
    badge.textContent = `${audit.id} · ${state} · 任务 ${jobTxt}`;
  }

  function statusPill(status) {
    const s = AUDIT_STATUS[status] || { cls: 'pending', text: status, icon: '•' };
    return `<span class="audit-pill audit-pill-${s.cls}">${s.icon} ${escapeHtml(s.text)}</span>`;
  }

  function renderAuditResult(audit) {
    const empty = $('#audit-empty');
    const out = $('#audit-result');
    auditBadge(audit);
    if (!audit) { empty.hidden = false; out.hidden = true; resultSig = ''; return; }
    empty.hidden = true;
    out.hidden = false;

    const sig = JSON.stringify({
      id: audit.id, status: audit.status, concl: audit.conclusion.status,
      counts: audit.counts,
      jobs: (audit.jobs || []).map((j) => j.id + j.status),
      controls: audit.controls.map((c) => [c.id, c.status, c.detected_samples, c.matched_samples]),
    });
    if (sig === resultSig) return;
    resultSig = sig;

    out.innerHTML = renderOverall(audit) + renderControls(audit) + renderSamples(audit);
  }

  function renderOverall(audit) {
    const concl = audit.conclusion;
    const status = concl.status;
    const headline = {
      detected: '已检出告警边界差异',
      missed: '漏检：样例全部完成可比运行，但对照件都符合预期',
      undetermined: '无法判定：可比运行未全部完成',
      pending: '核查进行中：等待对照件运行结束',
    }[status] || concl.status_text;

    let reasonHtml = '';
    if (status === 'undetermined' || status === 'pending') {
      const rs = [];
      audit.controls.forEach((c) => {
        if (c.status === 'undetermined' || c.status === 'pending') {
          (c.reasons || []).forEach((r) => rs.push(`${c.label}：${r}`));
        }
      });
      if (rs.length) {
        reasonHtml = `<ul class="audit-reasons">${rs.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}</ul>`;
      }
    }
    if (status === 'missed') {
      reasonHtml = `<p class="audit-reasons-text">${escapeHtml(concl.reasons.join('；'))}</p>`;
    }

    let evidenceHtml = '';
    if (concl.detected) evidenceHtml = renderEvidence(concl.detected);
    else if (status === 'detected' && audit.controls.some((c) => c.status === 'detected')) {
      // 整体已检出，取第一个有证据的对照件
      const withEv = audit.controls.find((c) => c.status === 'detected' && c.evidence);
      if (withEv) evidenceHtml = renderEvidence(withEv.evidence, withEv.label);
    }

    return `<div class="audit-overall audit-overall-${status}">
      <div class="audit-overall-head">
        ${statusPill(status)}
        <h3>${escapeHtml(headline)}</h3>
      </div>
      <div class="audit-overall-meta hint">
        核查轮次 <code>${escapeHtml(audit.id)}</code> ·
        ${escapeHtml(audit.profile_label)} ·
        ${audit.sample_count} 条样例${audit.custom_added ? '（含 1 条补写）' : ''} ·
        执行 GCC 编译与实跑
      </div>
      ${reasonHtml}
      ${evidenceHtml}
    </div>`;
  }

  function renderEvidence(ev, label) {
    const expected = ev.expected;
    const ctrl = ev.control;
    const base = ev.baseline;
    const rcTxt = (r) => (r == null ? '—（超时/未执行）' : String(r));
    const frags = [];
    (expected.stdout_contains || []).forEach((f) => frags.push(`stdout 含 <code>${escapeHtml(f)}</code>`));
    (expected.stderr_contains || []).forEach((f) => frags.push(`stderr 含 <code>${escapeHtml(f)}</code>`));
    const ex = (lines) => (lines && lines.length
      ? `<pre class="log">${escapeHtml(lines.join('\n'))}</pre>` : '<div class="hint">（无输出摘录）</div>');
    const ctrlReasons = (ctrl.reasons || []).map((r) => `<li>${escapeHtml(r)}</li>`).join('');

    return `<div class="audit-evidence">
      <div class="audit-evidence-title">检出样例${label ? '（来自 ' + escapeHtml(label) + '）' : ''}：
        <code>${escapeHtml(ev.sample_id)}</code> ${escapeHtml(ev.sample_name)}</div>
      <div class="audit-evidence-grid">
        <div class="audit-evidence-card expected">
          <div class="audit-card-title">预期</div>
          <div>退出码 <b>${expected.rc}</b></div>
          <ul class="audit-frag-list">${frags.map((f) => `<li>${f}</li>`).join('') || '<li>（无输出片段）</li>'}</ul>
        </div>
        <div class="audit-evidence-card baseline">
          <div class="audit-card-title">原版（稳定版）实测</div>
          <div>退出码 <b>${rcTxt(base.rc)}</b> · <span class="ok">符合预期</span></div>
          ${ex(base.stdout_excerpt)}
        </div>
        <div class="audit-evidence-card control">
          <div class="audit-card-title">对照件实测</div>
          <div>退出码 <b>${rcTxt(ctrl.rc)}</b> · <span class="bad">不符预期</span></div>
          ${ex(ctrl.stdout_excerpt)}
          <ul class="audit-frag-list bad">${ctrlReasons}</ul>
        </div>
      </div>
    </div>`;
  }

  function renderControls(audit) {
    const cards = audit.controls.map((c) => {
      let bodyText = '';
      if (c.status === 'detected') {
        const ev = c.evidence || {};
        bodyText = `检出样例 <code>${escapeHtml(ev.sample_id || '')}</code>：`
          + `原版通过，对照件正常退出（rc=${ev.control ? ev.control.rc : '—'}）但不符预期。`;
      } else {
        bodyText = (c.reasons || []).map((r) => escapeHtml(r)).join('；');
      }
      const counts = c.status === 'pending' ? ''
        : `<span class="hint">命中边界 ${c.detected_samples} 条 · 未触及 ${c.matched_samples} 条</span>`;
      const compileTag = c.compile_ok === null ? ''
        : (c.compile_ok
          ? '<span class="audit-tag ok">对照件编译成功</span>'
          : '<span class="audit-tag bad">对照件编译失败</span>');
      return `<div class="audit-control-card status-${escapeHtml(c.status)}">
        <div class="audit-control-head">
          ${statusPill(c.status)}
          <b>${escapeHtml(c.label)}</b>
        </div>
        <div class="audit-control-mutation hint">${escapeHtml(c.mutation)}</div>
        <div class="audit-control-hint">${escapeHtml(c.boundary_hint)}</div>
        <div class="audit-control-body">${bodyText}</div>
        <div class="audit-control-foot">${counts} ${compileTag}</div>
      </div>`;
    }).join('');
    return `<div class="audit-controls-grid">${cards}</div>`;
  }

  function renderSamples(audit) {
    const rows = (audit.samples || []).map((s) => {
      const checks = [];
      if (s.custom) checks.push('<span class="audit-tag custom">本轮补写</span>');
      const conc = (audit.controls || []).map((c) => {
        const row = (c.samples || []).find((x) => x.sample_id === s.id);
        if (!row) return `<span class="audit-sample-verdict muted">—</span>`;
        if (row.baseline.state !== 'passed') {
          return `<span class="audit-sample-verdict warn" title="原版不符预期，不能作为检出证据">原版不符</span>`;
        }
        if (row.control.state === 'passed') {
          return `<span class="audit-sample-verdict miss" title="对照件也符合预期（未触及该边界）">未触及</span>`;
        }
        if (row.control.timed_out) {
          return `<span class="audit-sample-verdict warn" title="对照件超时，不能作为检出证据">超时</span>`;
        }
        if (typeof row.control.rc === 'number' && row.control.rc < 0) {
          return `<span class="audit-sample-verdict warn" title="对照件异常退出（被信号终止），不能作为检出证据">异常退出</span>`;
        }
        return `<span class="audit-sample-verdict hit" title="原版通过、对照件不符预期">检出</span>`;
      }).join('');
      return `<tr>
        <td><code>${escapeHtml(s.id)}</code> ${checks.join(' ')}</td>
        <td>${escapeHtml(s.name)}</td>
        <td class="audit-sample-conc">${conc}</td>
      </tr>`;
    }).join('');

    return `<details class="audit-samples" open>
      <summary>逐样例核查矩阵（${audit.samples.length} 条）</summary>
      <div class="table-wrap"><table class="audit-sample-table">
        <thead><tr>
          <th>样例</th><th>说明</th>
          <th>${audit.controls.map((c) => escapeHtml(c.label)).join('</th><th>')}</th>
        </tr></thead>
        <tbody>${rows}</tbody>
      </table></div>
      <div class="hint">“检出”= 原版通过该样例、对照件正常退出却不符预期；“未触及”= 两边都符合预期（边界没测到）；
        “原版不符/超时/异常退出”= 该样例不构成可比证据，相关对照件不能据此判漏检。</div>
    </details>`;
  }

  /* ---------------- 轮询 ---------------- */

  async function refresh(force) {
    try {
      const st = await api('/api/state');
      catalog = st.audit_catalog;
      currentAudit = st.current_audit;
      // 历史核查缓存失效：当前核查每 2s 更新一次
      if (currentAudit) auditHistoryCache.delete(currentAudit.id);
      renderSampleList();
      renderAuditSelect(st.audits || [], st.current_audit_id);
      renderAuditResult(getAuditToShow());
      if (force) updateSelectionHint();
    } catch (e) {
      /* 网页主状态轮询会显示连接错误，这里静默 */
    }
  }

  refresh(false);
  setInterval(() => refresh(false), 2000);
})();
