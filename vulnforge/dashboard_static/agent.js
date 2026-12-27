/* Assessment agent view (Batch 9). Builds DOM with textContent only; server strings are never parsed as HTML. */
(() => {
  'use strict';

  const API = '/api/vf/agent/assessments';
  let selectedId = '';
  let pollTimer = null;

  const byId = (id) => document.getElementById(id);

  async function request(url, options = {}) {
    const init = { headers: { Accept: 'application/json' }, ...options };
    if (options.body) init.headers = { ...init.headers, 'Content-Type': 'application/json' };
    const response = await fetch(url, init);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : `Request failed (${response.status})`);
    return data;
  }

  function cell(text) {
    const td = document.createElement('td');
    td.textContent = text == null || text === '' ? '—' : String(text);
    return td;
  }

  function fmtTime(epoch) {
    if (!epoch) return '—';
    return new Date(Number(epoch) * 1000).toLocaleString();
  }

  function renderList(items) {
    const body = byId('agent-list-body');
    body.textContent = '';
    if (!items.length) {
      const tr = document.createElement('tr');
      const td = cell('No assessments yet.');
      td.colSpan = 5;
      td.className = 'table-empty';
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }
    items.forEach((a) => {
      const tr = document.createElement('tr');
      tr.tabIndex = 0;
      tr.className = 'agent-row';
      tr.dataset.id = a.assessment_id;
      tr.append(cell(a.assessment_id), cell(a.target), cell(a.status), cell(a.safety_mode), cell(fmtTime(a.updated_at)));
      tr.addEventListener('click', () => select(a.assessment_id));
      tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') select(a.assessment_id); });
      body.appendChild(tr);
    });
  }

  function renderApprovals(state) {
    const box = byId('agent-approvals');
    box.textContent = '';
    if (state.assessment.status !== 'AWAITING_APPROVAL') return;
    const pending = state.approvals.filter((a) => a.status === 'PENDING');
    pending.forEach((a) => {
      const form = document.createElement('form');
      form.className = 'agent-approval';
      const label = document.createElement('p');
      label.textContent = `Sensitive operation waiting for approval: ${a.class_id}. This class sends an identity claim to the target. Type the exact phrase below to approve it for this assessment.`;
      const phrase = document.createElement('code');
      phrase.textContent = `APPROVE ${a.class_id}`;
      const input = document.createElement('input');
      input.className = 'text-input';
      input.type = 'text';
      input.autocomplete = 'off';
      input.placeholder = `APPROVE ${a.class_id}`;
      const submit = document.createElement('button');
      submit.className = 'button button-primary';
      submit.type = 'submit';
      submit.textContent = 'Approve and resume';
      const error = document.createElement('p');
      error.className = 'form-error';
      error.hidden = true;
      form.append(label, phrase, input, submit, error);
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        error.hidden = true;
        try {
          await request(`${API}/${encodeURIComponent(state.assessment.assessment_id)}/approve`, {
            method: 'POST', body: JSON.stringify({ class_id: a.class_id, confirmation: input.value }),
          });
          await refreshDetail();
        } catch (err) {
          error.textContent = err.message;
          error.hidden = false;
        }
      });
      box.appendChild(form);
    });
  }

  function renderHypotheses(state) {
    const body = byId('agent-hyp-body');
    body.textContent = '';
    state.hypotheses.forEach((h) => {
      const tr = document.createElement('tr');
      tr.append(cell(h.class_id), cell(h.claim), cell(h.status), cell(h.scanner_status));
      body.appendChild(tr);
    });
    if (!state.hypotheses.length) {
      const tr = document.createElement('tr');
      const td = cell('No hypotheses were generated from the observed evidence.');
      td.colSpan = 4;
      tr.appendChild(td);
      body.appendChild(tr);
    }
  }

  function renderDetail(state) {
    byId('agent-detail').hidden = false;
    byId('agent-detail-title').textContent = `${state.assessment.assessment_id} · ${state.assessment.target}`;
    byId('agent-status-note').textContent = `Status: ${state.assessment.status}. ${state.assessment.status_note || ''} ${state.notice}`;
    const status = state.assessment.status;
    byId('agent-pause').disabled = status !== 'RUNNING';
    byId('agent-resume').disabled = status !== 'PAUSED';
    byId('agent-stop').disabled = !['RUNNING', 'PAUSED'].includes(status);
    const reasoning = byId('agent-reasoning');
    reasoning.textContent = '';
    state.reasoning_summary.forEach((line) => {
      const li = document.createElement('li');
      li.textContent = line;
      reasoning.appendChild(li);
    });
    byId('agent-rounds-out').textContent = JSON.stringify(state.rounds.map((r) => ({
      round: r.round, kind: r.kind, scan_id: r.scan_id, classes: JSON.parse(r.classes || '[]'), finished: Boolean(r.finished_at),
    })), null, 2);
    renderApprovals(state);
    renderHypotheses(state);
  }

  async function refreshList() {
    const data = await request(API);
    renderList(data.assessments);
  }

  async function refreshDetail() {
    if (!selectedId) return;
    const state = await request(`${API}/${encodeURIComponent(selectedId)}`);
    renderDetail(state);
    return state;
  }

  function select(id) {
    selectedId = id;
    refreshDetail().catch((err) => { byId('agent-status-note').textContent = err.message; });
  }

  function schedulePoll() {
    if (pollTimer) return;
    pollTimer = setInterval(async () => {
      if (!document.querySelector('[data-view="agent"].is-visible')) return;
      try {
        await refreshList();
        await refreshDetail();
      } catch (_) { /* transient; next tick retries */ }
    }, 3000);
  }

  async function control(action) {
    if (!selectedId) return;
    try {
      await request(`${API}/${encodeURIComponent(selectedId)}/${action}`, { method: 'POST' });
      await refreshDetail();
    } catch (err) {
      byId('agent-status-note').textContent = err.message;
    }
  }

  function bind() {
    byId('agent-create-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const error = byId('agent-create-error');
      error.hidden = true;
      const payload = {
        target_url: byId('agent-target').value.trim(),
        safety_mode: byId('agent-safety').value,
        test_profile: byId('agent-profile').value,
        max_rounds: Number(byId('agent-rounds').value),
        provider: byId('agent-provider').value,
        authorized: byId('agent-authorized').checked,
      };
      try {
        const created = await request(API, { method: 'POST', body: JSON.stringify(payload) });
        selectedId = created.assessment.assessment_id;
        await refreshList();
        await refreshDetail();
      } catch (err) {
        error.textContent = err.message;
        error.hidden = false;
      }
    });
    byId('agent-pause').addEventListener('click', () => control('pause'));
    byId('agent-resume').addEventListener('click', () => control('resume'));
    byId('agent-stop').addEventListener('click', () => control('stop'));
  }

  window.VulnForgeAgent = {
    load() {
      refreshList().catch((err) => { byId('agent-create-error').textContent = err.message; byId('agent-create-error').hidden = false; });
      schedulePoll();
    },
  };

  document.addEventListener('DOMContentLoaded', bind);
})();
