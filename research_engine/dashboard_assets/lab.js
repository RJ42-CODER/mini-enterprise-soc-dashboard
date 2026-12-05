'use strict';

const byId = id => document.getElementById(id);
const stages = {
  evidence_reliability: 'E1 · Evidence reliability', source_attribution: 'E2 · Source attribution',
  action_proportionality: 'E3 · Action proportionality', dry_run_authorization: 'E4 · Dry-run authorization',
  verification: 'E5 · Independent verification'
};
let token = '', session = '', selected = '', busy = false, view = 'overview';

function node(tag, value, className) {
  const element = document.createElement(tag);
  if (value != null) element.textContent = String(value);
  if (className) element.className = className;
  return element;
}

function display(value) {
  if (value == null || value === '') return 'Unknown';
  if (typeof value === 'object') return Object.keys(value).length ? JSON.stringify(value, null, 2) : 'None recorded';
  return String(value);
}

function fields(target, values) {
  const list = node('dl');
  for (const [label, value] of Object.entries(values)) list.append(node('dt', label), node('dd', display(value)));
  target.replaceChildren(list);
}

async function request(path, options = {}) {
  const response = await fetch(path, {...options, headers: {...options.headers, Authorization: `Bearer ${token}`}, cache: 'no-store'});
  const body = await response.json();
  if (!response.ok) {
    const error = new Error(body.error || 'Research request failed');
    error.status = response.status;
    throw error;
  }
  return body;
}

function show(name) {
  view = name;
  for (const section of document.querySelectorAll('.view')) section.hidden = section.id !== name;
  for (const button of document.querySelectorAll('[data-view]')) button.setAttribute('aria-current', String(button.dataset.view === name));
  document.querySelector('nav').hidden = name === 'presentation';
  byId('operational-link').hidden = name === 'presentation';
}

function execute(callback) {
  return async event => {
    event?.preventDefault();
    if (busy) return;
    busy = true;
    byId('notice').textContent = '';
    try { await callback(event); }
    catch (error) { byId('notice').textContent = error.message; }
    finally { busy = false; }
  };
}

function clearDetail() {
  selected = '';
  for (const id of ['incident','history','report-data','stages']) byId(id).textContent = 'Select a replayed event or research case.';
  for (const id of ['copy','export']) byId(id).disabled = true;
}

const send = (path, data) => request(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)});
const endpoint = () => `/api/sessions/${session}`;

async function replaceSession(create) {
  if (session) {
    try { await request(endpoint(), {method:'DELETE'}); }
    catch (error) { if (error.status !== 404) throw error; }
  }
  session = '';
  clearDetail();
  session = (await create()).session;
}

function eventTable(events, preview) {
  if (!events.length) return node('p', 'No replayed events.', 'muted');
  const wrapper = node('div', null, 'table-wrap');
  const table = node('table');
  const header = node('tr');
  for (const title of ['Event', 'Kind', 'Source', 'Time']) header.append(node('th', title));
  const thead = node('thead'); thead.append(header); table.append(thead);
  const tbody = node('tbody');
  for (const event of events) {
    const row = node('tr'), cell = node('td');
    if (preview) cell.append(node('span', event.signature));
    else {
      const button = node('button', event.signature);
      button.onclick = execute(() => selectEvent(event.event_id));
      cell.append(button);
    }
    row.append(cell, node('td', event.kind), node('td', event.source_ip),
      node('td', event.timestamp || (event.source_wall_time ? `${event.source_wall_time} (wall clock)` : 'Unknown')));
    tbody.append(row);
  }
  table.append(tbody); wrapper.append(table); return wrapper;
}

async function render(state, key) {
  if (key !== session) return;
  const rejected = Object.values(state.rejected).reduce((a,b) => a+b, 0);
  const progress = byId('progress'); progress.max = Math.max(1,state.accepted); progress.value = state.processed;
  byId('metadata').textContent = `${state.dataset} · ${state.provenance} · ${state.accepted} accepted for replay`;
  byId('counts').textContent = `${state.state} · ${state.processed}/${state.accepted} replayed · ${rejected} rejected (${state.rejected.DUPLICATE_IN_WINDOW || 0} duplicates)`;
  if (!byId('speed').matches(':focus')) byId('speed').value = state.speed;
  const allowed = {start:['READY','STOPPED','COMPLETE'], pause:['PLAYING'], resume:['PAUSED'], stop:['PLAYING','PAUSED'], reset:['READY','PLAYING','PAUSED','STOPPED','COMPLETE']};
  for (const button of document.querySelectorAll('[data-action]')) button.disabled = !allowed[button.dataset.action].includes(state.state);
  const counters = [['Replayed events',state.processed],['Detection alerts',state.alerts],['Research cases',state.research_incidents.length],['Provenance',state.provenance]];
  byId('metrics').replaceChildren(...counters.map(([label,value]) => {
    const card = node('div',null,'metric'); card.append(node('small',label),node('strong',value)); return card;
  }));
  byId('feed').replaceChildren(eventTable(state.preview.length ? state.preview : state.events, state.preview.length > 0));
  byId('timeline').replaceChildren(eventTable(state.events,false));
  for (const incident of state.research_incidents) {
    const button = node('button', `Inspect ${incident}`);
    button.onclick = execute(() => selectEvent(incident)); byId('timeline').append(button);
  }
  fields(byId('analytics-data'), {'Replay status':state.state, 'Replayed':state.processed, 'Accepted':state.accepted,
    'Rejection categories':state.rejected, 'Event categories':state.categories, 'Alert severity':state.severity,
    'Decision distributions':state.decisions, 'Phase 7 verified tests':'282 passing', 'Baseline comparison':'Pending measurement',
    'Public ground truth':'Separate offline evaluation only'});
  if (view === 'presentation' && state.provenance === 'SYNTHETIC') {
    byId('demo-progress').textContent = `${state.processed} of ${state.accepted} synthetic records · ${state.state}`;
    const cards = await Promise.all(state.research_incidents.map(async (id, index) => {
      const report = await request(`/api/sessions/${key}/report/${id}`);
      const card = node('article',null,'panel');
      card.append(node('h2', `Case ${index+1}`));
      const detail = node('div'); fields(detail, {
        'E4 dry-run':report.assessment.dry_run_authorization?.status,
        'E4 reasons':report.assessment.dry_run_authorization?.reasons,
        'E5 verification':report.assessment.verification?.status,
        'E5 mode':report.assessment.verification?.mode
      }); card.append(detail); return card;
    }));
    if (key === session) byId('demo-cases').replaceChildren(...cards);
  }
}

async function refresh() {
  const key = session;
  if (!key) return;
  try { await render(await request(`/api/sessions/${key}`),key); }
  catch (error) {
    if (error.status === 404) { session = ''; clearDetail(); }
    throw error;
  }
}

async function selectEvent(id) {
  const detail = await request(`${endpoint()}/event/${id}`);
  selected = id;
  const event = detail.event, investigation = detail.investigation;
  fields(byId('incident'), {'Event class':event.kind, 'Provenance':event.source_provenance, 'Source':event.source_ip,
    'Destination':event.target_ip, 'Detection reason':event.detection_reason, 'Detection method':event.detection_method,
    'Threshold':event.threshold_value, 'Observed value':event.observed_value, 'Evidence reference':event.source_ref || event.event_id,
    'Related cases':investigation.I2_history?.related_incidents, 'Missing information':investigation.I5_report?.missing_information});
  fields(byId('history'), {'Address history':investigation.I2_history, 'Identity and reputation':investigation.I3_reputation});
  fields(byId('report-data'), {'Evidence and explanation':investigation.I1_explanation, 'History':investigation.I2_history,
    'Findings and next steps':investigation.I5_report, 'Review provenance':investigation.I6_feedback});
  byId('stages').replaceChildren(...Object.entries(stages).map(([key,title]) => {
    const stage = detail.assessment?.[key]; const card = node('article',null,'panel');
    card.append(node('h2',title)); const facts = node('div');
    fields(facts, {'Status':stage?.status, 'Explanation':stage?.explanation, 'Reasons':stage?.reasons,
      'Missing':stage?.missing, 'Mode':stage?.mode, 'Evaluated at':key === 'verification' ? detail.assessment?.verification_evaluated_at : detail.assessment?.evaluated_at,
      'Evidence digest':detail.assessment?.evidence_input_sha256, 'Next steps':detail.assessment?.next_steps});
    card.append(facts); return card;
  }));
  for (const id of ['copy','export']) byId(id).disabled = false;
  show('investigation');
}

byId('login').onsubmit = execute(async () => {
  token = byId('token').value.trim();
  try {
    const datasets = await request('/api/datasets');
    byId('dataset').replaceChildren(...datasets.map(item => {
      const option = node('option', `${item.name} · ${item.provenance}`); option.value = item.id; option.disabled = !item.available; return option;
    }));
  } catch (error) { token = ''; throw error; }
  byId('token').value = ''; byId('login').hidden = true; byId('workspace').hidden = false; byId('disconnect').hidden = false;
  clearDetail(); show('overview');
});
byId('disconnect').onclick = execute(async () => {
  try { if (session) await request(endpoint(),{method:'DELETE'}); }
  finally {
    session = ''; token = ''; clearDetail(); byId('demo-cases').replaceChildren(); byId('demo-progress').textContent = '';
    for (const id of ['metrics','timeline','feed','analytics-data','counts']) byId(id).replaceChildren();
    byId('metadata').textContent = 'Select a dataset.'; byId('progress').value = 0;
    byId('workspace').hidden = true; byId('login').hidden = false; byId('disconnect').hidden = true;
  }
});
for (const button of document.querySelectorAll('[data-view]')) button.onclick = () => show(button.dataset.view);
byId('load').onclick = execute(async () => {
  await replaceSession(() => send('/api/sessions',{dataset:byId('dataset').value})); await refresh();
});
byId('upload').onsubmit = execute(async () => {
  const file = byId('file').files[0];
  if (!file || file.size > 2*1024*1024) throw new Error('Select a file no larger than 2 MiB.');
  await replaceSession(() => request('/api/uploads',{method:'POST',headers:{'X-Filename':file.name},body:file}));
  byId('file').value = ''; await refresh();
});
for (const button of document.querySelectorAll('[data-action]')) button.onclick = execute(async () => {
  const action = button.dataset.action;
  if (action === 'reset' || action === 'start') clearDetail();
  if (session) await render(await send(`${endpoint()}/control`,{action}),session);
});
byId('speed').onchange = execute(async () => {
  if (session) await render(await send(`${endpoint()}/control`,{action:'speed',speed:Number(byId('speed').value)}),session);
});
byId('demo').onclick = execute(async () => {
  byId('demo-cases').replaceChildren();
  await replaceSession(() => send('/api/sessions',{dataset:'presentation'}));
  await render(await send(`${endpoint()}/control`,{action:'start'}),session);
});
byId('exit-demo').onclick = () => show('overview');
byId('evaluation').onclick = execute(async () => {
  const panel = byId('labels');
  if (!panel.hidden) { panel.hidden = true; return; }
  const totals = await request('/api/evaluation-labels');
  fields(panel, {'Evaluation collection':totals.collection, 'Recorded label totals':totals.labels});
  panel.hidden = false;
});
async function reportText() { return JSON.stringify(await request(`${endpoint()}/report/${selected}`),null,2); }
byId('copy').onclick = execute(async () => { await navigator.clipboard.writeText(await reportText()); byId('notice').textContent = 'Anonymized report copied.'; });
byId('export').onclick = execute(async () => {
  const url = URL.createObjectURL(new Blob([await reportText()],{type:'application/json'}));
  const link = node('a'); link.href = url; link.download = 'research-investigation.json'; link.click();
  setTimeout(() => URL.revokeObjectURL(url),1000);
});
setInterval(async () => {
  if (!session || busy) return;
  busy = true;
  try { await refresh(); }
  catch (error) { byId('notice').textContent = error.message; }
  finally { busy = false; }
}, 1000);
