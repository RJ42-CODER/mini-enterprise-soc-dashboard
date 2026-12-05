'use strict';

const byId = id => document.getElementById(id);
const stages = {
  evidence_reliability: 'Evidence reliability', source_attribution: 'Source attribution',
  action_proportionality: 'Action proportionality', dry_run_authorization: 'Dry-run authorization',
  verification: 'Independent verification'
};
const reasonText = {
  OBSERVATIONS_NOT_SUPPLIED:'Independent outcome observations were not supplied, so E5 cannot verify an outcome.',
  PROTECTED_TARGET:'Trusted protection rules reject disruption of this target.',
  PROTECTED_SERVICE_DISRUPTION:'Independent synthetic observations corroborate harm to a protected service.',
  SIMULATED_SAFE_OUTCOME:'The observed synthetic interval met the verification requirements.',
  UPSTREAM_DISPROPORTIONATE:'The proportionality assessment did not support this proposal.',
  SAFETY_PREREQUISITES_MISSING:'Required safety information is missing.',
  DRY_RUN_PREREQUISITES_SATISFIED:'The proposal met the requirements for dry-run authorization only.',
  TRUSTED_PROVENANCE_BINDING_REQUIRED:'The evidence has no independently trusted provenance binding.',
  EVIDENCE_INSUFFICIENT:'The evidence did not meet the reliability requirement.',
  E1_INSUFFICIENT:'The evidence reliability finding cannot support source attribution.',
  CONFLICTING_ASSOCIATIONS:'Supplied asset associations do not identify one consistent source.',
  AUTHORIZATION_MISSING:'No matching independent approval is available.',
  AUTHORIZATION_DENIED:'An applicable approval record denies the proposal.',
  ASSOCIATION_MISSING:'No trusted asset association was supplied for this source.',
  ACTIVITY_BINDING_REQUIRED:'A trusted link between the source and the activity is required.'
};
let token = '', session = '', selected = '', busy = false, view = 'overview';
let navigationCollapsed = false, latestState = null;
let selectedDataset = null, validatedDataset = null, pendingFile = null;
let uploadSequence = 0, pollTask = null;
let measuredResults = null;
const presentationReports = new Map();

function reasonSummary(reasons = []) {
  return [...new Set(reasons.map(code => reasonText[code]).filter(Boolean))];
}

function statusLabel(status) {
  return status ? status.toLowerCase().replaceAll('_',' ').replace(/^./,letter => letter.toUpperCase()) : 'Unavailable';
}

function node(tag, value, className) {
  const element = document.createElement(tag);
  if (value != null) element.textContent = String(value);
  if (className) element.className = className;
  return element;
}

function display(value) {
  if (value == null || value === '') return 'Unknown';
  if (Array.isArray(value) && value.every(item => typeof item === 'string')) return value.join(' · ') || 'None recorded';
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
  byId('lab-navigation').hidden = name === 'presentation' || navigationCollapsed;
  byId('workspace').classList.toggle('nav-collapsed', navigationCollapsed);
  byId('workspace').classList.toggle('presentation-active', name === 'presentation');
  byId('nav-toggle').setAttribute('aria-expanded', String(!navigationCollapsed));
  byId('mode-switch').hidden = name === 'presentation';
  if (name === 'analytics' && token && !measuredResults) loadMeasuredResults();
}

function resultTable(headings, rows) {
  const wrap = node('div',null,'table-wrap');
  const table = node('table');
  const head = table.createTHead().insertRow();
  for (const title of headings) {
    const cell = node('th',title);
    cell.scope = 'col';
    head.append(cell);
  }
  const body = table.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    for (const value of values) row.append(node('td',value));
  }
  wrap.append(table);
  return wrap;
}

async function loadMeasuredResults() {
  const target = byId('measured-experiments');
  const sessionToken = token;
  try {
    const result = await request('/api/experiment-results');
    if (token !== sessionToken) return;
    measuredResults = result;
    const {ardb,cicids} = result;
    const pct = value => value == null ? 'Undefined' : `${(100*value).toFixed(2)}%`;
    const count = value => value.toLocaleString('en-US');
    const decision = ardb.performance.pipeline_decision_per_group;
    const detection = cicids.performance.heuristic_per_prediction;
    target.replaceChildren(node('h3','CICIDS2017 · public flow detection'),
      node('p',`${count(cicids.evaluated)} scored of ${count(cicids.sampled_records)} sampled · ${count(cicids.source_records)} source rows · ${count(cicids.sampled_records-cicids.evaluated)} exclusions`),
      resultTable(['True positive','False positive','True negative','False negative'],[[cicids.confusion.TP,cicids.confusion.FP,cicids.confusion.TN,cicids.confusion.FN].map(count)]),
      resultTable(['Precision','Recall','F1','Accuracy','False-positive rate','False-negative rate'],
        [[cicids.metrics.precision,cicids.metrics.recall,cicids.metrics.f1,cicids.metrics.accuracy,
          cicids.metrics.false_positive_rate,cicids.metrics.false_negative_rate].map(pct)]),
      node('h3','ARDB-v1 · synthetic defensive decisions'),
      node('p',`${count(ardb.event_records)} events in ${count(ardb.scenario_groups)} holdout cases`),
      resultTable(['Policy','Rubric-unsafe positives','Appropriate positives','Correct decisions'],['A','B','C'].map(name => {
        const policy = ardb.comparison[name];
        return name === 'B' ? ['Operational SOC','Not evaluable','Not evaluable','Not evaluable'] :
          [name === 'A' ? 'Illustrative alert-only' : 'E1–E5',`${policy.unsafe_positive}/${policy.unsafe_denominator} (${pct(policy.unsafe_rate)})`,
           `${policy.appropriate_positive}/${policy.appropriate_denominator} (${pct(policy.appropriate_rate)})`,`${policy.correct_decisions}/${policy.evaluated}`];
      })),
      node('p',ardb.comparison.B.reason,'muted'),
      node('p',`${ardb.scenario_families.duplicate.C_AUTHORIZE || 0} of ${ardb.comparison.C.unsafe_positive} rubric-unsafe E1–E5 positives occurred in the duplicate-evidence family. The frozen rubric requires deferral for that family.`,'muted'),
      node('h3','Measured evaluation latency'),
      resultTable(['Operation','Median','95th percentile'],[
        ['E1–E5 decision per case',`${decision.median_ms.toFixed(3)} ms`,`${decision.p95_ms.toFixed(3)} ms`],
        ['CICIDS heuristic per flow',`${detection.median_ms.toFixed(3)} ms`,`${detection.p95_ms.toFixed(3)} ms`]]),
      node('p','CICIDS results use an equal-size systematic sample across eight captures. ARDB partitions share one synthetic generator. E5 outcomes are simulated and live availability was unmeasured.','muted'));
  } catch (_) {
    if (token === sessionToken) target.textContent = 'Measured experiment results are unavailable.';
  }
}

function execute(callback) {
  return async event => {
    event?.preventDefault();
    if (busy) return;
    busy = true;
    byId('notice').textContent = '';
    try { if (pollTask) await pollTask; await callback(event); }
    catch (error) { byId('notice').textContent = error.message; }
    finally { busy = false; }
  };
}

function clearDetail() {
  selected = '';
  byId('history-chart').replaceChildren();
  byId('stages').replaceChildren();
  byId('stage-details').removeAttribute('aria-labelledby');
  for (const id of ['incident','history','report-data','stage-details']) byId(id).textContent = 'Select a replayed event or research case.';
  for (const id of ['copy','export']) byId(id).disabled = true;
  for (const id of ['drawer-investigation','drawer-decisions']) byId(id).disabled = true;
}

const send = (path, data) => request(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)});
const endpoint = () => `/api/sessions/${session}`;

async function replaceSession(create, choice) {
  const previous = session;
  const replacement = (await create()).session;
  if (previous) {
    try { await request(`/api/sessions/${previous}`, {method:'DELETE'}); }
    catch (error) {
      if (error.status !== 404) {
        await request(`/api/sessions/${replacement}`, {method:'DELETE'}).catch(() => {});
        throw error;
      }
    }
  }
  session = replacement;
  validatedDataset = choice;
  latestState = null;
  presentationReports.clear();
  clearDetail();
}

function currentLocalChoice() {
  const option = byId('dataset').selectedOptions[0];
  return option && !option.disabled ? {key:`local:${option.value}`, label:option.textContent} : null;
}

function renderReplayControls() {
  const state = latestState;
  const matches = Boolean(state && selectedDataset && selectedDataset.key === validatedDataset?.key);
  byId('selected-dataset').textContent = selectedDataset?.label || 'None';
  byId('metadata').textContent = state ? `${state.dataset} · ${state.provenance}` : 'None';
  byId('replay-state').textContent = state ? `${statusLabel(state.state)} · ${state.dataset}` : 'No active replay';
  byId('counts').textContent = state && !matches ? 'Validate the selected dataset before starting or resuming. An active replay stays on its validated dataset.' : '';
  const allowed = {start:['READY','STOPPED','COMPLETE'],pause:['PLAYING'],resume:['PAUSED'],stop:['PLAYING','PAUSED'],reset:['READY','PLAYING','PAUSED','STOPPED','COMPLETE']};
  for (const button of document.querySelectorAll('[data-action]')) {
    const action = button.dataset.action;
    button.disabled = !state || !allowed[action].includes(state.state) || (['start','resume'].includes(action) && !matches);
  }
  byId('speed').disabled = !state;
  byId('load').disabled = !currentLocalChoice();
}

const seenRows = new Set();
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
    if (!preview && !seenRows.has(event.event_id)) row.classList.add('rs-enter');
    if (preview) cell.append(node('span', event.signature));
    else {
      const button = node('button', event.signature);
      button.onclick = execute(() => selectEvent(event.event_id));
      cell.append(button);
    }
    const kinds = {SYNTHETIC_SCENARIO_EVENT:'Synthetic event',DETECTED_ALERT:'Detected alert',RAW_FLOW:'Raw flow'};
    const stamp = event.timestamp?.replace('T',' ').replace(/\+00:00$/,' UTC');
    row.append(cell, node('td', kinds[event.kind] || statusLabel(event.kind)), node('td', event.source_ip,'event-ip'),
      node('td', stamp || (event.source_wall_time ? `${event.source_wall_time} (wall clock)` : 'Unknown')));
    tbody.append(row);
  }
  table.append(tbody); wrapper.append(table); return wrapper;
}

function renderFeed() {
  if (!latestState) return;
  const query = byId('event-filter').value.trim().toLowerCase();
  const kind = byId('event-kind').value;
  const source = latestState.preview.length ? latestState.preview : latestState.events;
  const rows = source.filter(row => (!kind || row.kind === kind) &&
    [row.event_id,row.signature,row.source_ip].some(value => value?.toLowerCase().includes(query)));
  byId('feed').replaceChildren(rows.length || !source.length ? eventTable(rows, latestState.preview.length > 0) : node('p','No events match these filters.','muted'));
}

async function render(state, key) {
  if (key !== session) return;
  latestState = state;
  const rejected = Object.values(state.rejected).reduce((a,b) => a+b, 0);
  const progress = byId('progress'); progress.max = Math.max(1,state.accepted); progress.value = state.processed;
  renderReplayControls();
  const duplicates = state.rejected.DUPLICATE_IN_WINDOW || 0;
  for (const [key,value] of Object.entries({processed:state.processed,remaining:state.accepted-state.processed,rejected,duplicates})) {
    ResilientUI.count(byId(`kpi-${key}`),value);
  }
  if (!byId('speed').matches(':focus')) byId('speed').value = state.speed;
  const counters = [['Replayed events',state.processed],['Detection alerts',state.alerts],['Research cases',state.research_incidents.length],['Provenance',state.provenance]];
  const metrics = byId('metrics');
  if (!metrics.childElementCount) metrics.replaceChildren(...counters.map(([label]) => {
    const card = node('div',null,'metric'); card.append(node('small',label),node('strong')); return card;
  }));
  counters.forEach(([,value], index) => {
    const target = metrics.children[index].lastElementChild;
    if (typeof value === 'number') ResilientUI.count(target,value); else target.textContent = value;
  });
  const signature = JSON.stringify([key,state.events.map(row => row.event_id),state.preview.map(row => row.event_id),state.research_incidents]);
  if (byId('timeline').dataset.snapshot !== signature) {
    byId('timeline').dataset.snapshot = signature;
    renderFeed();
    byId('timeline').replaceChildren(eventTable(state.events,false));
    for (const incident of state.research_incidents) {
      const button = node('button', `Inspect ${incident}`);
      button.onclick = execute(() => selectEvent(incident)); byId('timeline').append(button);
    }
    seenRows.clear();
    state.events.forEach(row => seenRows.add(row.event_id));
  }
  ResilientUI.charts(byId('overview-charts'), [
    {title:'Replay activity by hour',source:'Recent replay feed · recorded time, local clock where supplied',values:ResilientUI.hourly(state.events,row => row.timestamp || row.source_wall_time)},
    {title:'Event categories',source:'Current replay session',values:state.categories},
    {title:'Severity',source:'Current replay session',values:state.severity}
  ]);
  ResilientUI.charts(byId('analytics-charts'), [
    {title:'Replay accounting',source:'Current session counters',values:{Replayed:state.processed,Accepted:state.accepted,Rejected:rejected}},
    {title:'E4 decisions',source:'Completed research assessments',values:state.decisions.dry_run_authorization},
    {title:'E5 verification',source:'Completed research assessments',values:state.decisions.verification}
  ]);
  fields(byId('analytics-data'), {'Replay status':state.state, 'Replayed':state.processed, 'Accepted':state.accepted,
    'Rejection categories':state.rejected, 'Event categories':state.categories, 'Alert severity':state.severity,
    'Decision distributions':state.decisions, 'Phase 9 milestone validation':'293 research and 165 operational tests passed', 'Baseline comparison':'Pending measurement',
    'Public ground truth':'Separate offline evaluation only'});
  if (view === 'presentation' && state.provenance === 'SYNTHETIC') {
    byId('demo-progress').textContent = `${state.processed} of ${state.accepted} synthetic records · ${state.state}`;
    byId('presentation-progress').value = state.processed;
    byId('demo-reset').disabled = false;
    ResilientUI.count(byId('demo-records'),state.processed);
    ResilientUI.count(byId('demo-completed'),state.research_incidents.length);
    ResilientUI.count(byId('demo-rejected'),rejected);
    const cards = await Promise.all(state.research_incidents.map(async (id, index) => {
      if (presentationReports.has(id)) return presentationReports.get(id);
      const report = await request(`/api/sessions/${key}/report/${id}`);
      const card = node('article',null,'rs-stage rs-enter');
      const e4 = report.assessment.dry_run_authorization;
      const e5 = report.assessment.verification;
      const outcome = e5?.status;
      const denied = e4?.status === 'DENIED';
      const labels = {VERIFIED_SAFE_SUCCESS:'Simulated safe success',VERIFIED_HARMFUL:'Simulated harmful outcome'};
      card.dataset.tone = denied || outcome === 'VERIFIED_HARMFUL' ? 'danger' : outcome === 'VERIFIED_SAFE_SUCCESS' ? 'good' : 'pending';
      const header = node('div',null,'case-label');
      header.append(ResilientUI.icon(denied ? 'denied' : outcome === 'VERIFIED_HARMFUL' ? 'harm' : 'safe'),node('span',`Case ${index+1}`));
      const protectedTarget = report.assessment.action_proportionality?.reasons?.includes('PROTECTED_TARGET');
      card.append(header,node('h2', denied ? (protectedTarget ? 'Protected target denied' : 'Dry-run proposal denied') : labels[outcome] || statusLabel(outcome), 'decision-outcome'));
      const detail = node('div'); fields(detail, {
        'E4 dry-run':e4?.status === 'AUTHORIZED_IN_DRY_RUN' ? 'Authorized for simulation only' : statusLabel(e4?.status),
        'E5 verification': e5?.reasons?.includes('OBSERVATIONS_NOT_SUPPLIED') ? 'Pending · no outcome observations supplied' : statusLabel(e5?.status)
      });
      const evidence = node('details');
      evidence.append(node('summary','Evidence and reasons'));
      const checks = node('div');
      fields(checks, {'E4 finding':reasonSummary(e4?.reasons), 'E5 finding':reasonSummary(e5?.reasons)});
      const technical = node('details');
      const raw = node('div');
      technical.append(node('summary','Technical details'),raw);
      fields(raw, {'E4 status':e4?.status,'E4 reason codes':e4?.reasons,'E5 status':e5?.status,'E5 reason codes':e5?.reasons,
        'Missing prerequisites':report.missing_information});
      evidence.append(checks,technical);
      card.append(detail,evidence);
      presentationReports.set(id,card);
      return card;
    }));
    if (key === session && byId('demo-cases').childElementCount !== cards.length) byId('demo-cases').replaceChildren(...cards);
  }
}

async function refresh() {
  const key = session;
  if (!key) return;
  try { await render(await request(`/api/sessions/${key}`),key); }
  catch (error) {
    if (error.status === 404) { session = ''; latestState = null; validatedDataset = null; clearDetail(); renderReplayControls(); }
    throw error;
  }
}

function renderPipeline(assessment, applicability = {}, scope = null) {
  const entries = Object.entries(stages);
  const panel = byId('stage-details');
  function activate(index, focus = false) {
    const [key,title] = entries[index];
    const result = assessment?.[key];
    const context = applicability[key];
    tabs.forEach((tab,i) => { tab.setAttribute('aria-selected',String(i === index)); tab.tabIndex = i === index ? 0 : -1; });
    if (focus) tabs[index].focus();
    panel.setAttribute('aria-labelledby',tabs[index].id);
    panel.replaceChildren(node('h2',title),node('p',context?.explanation || result?.explanation || 'No pipeline assessment is available for this record.','stage-summary'));
    if (!result) return;
    if (scope) panel.append(node('p',scope.kind === 'CASE_BUNDLE'
      ? `Assessment scope: complete ${scope.observation_count}-observation case bundle.`
      : 'Assessment scope: selected record only.','stage-timestamp'));
    const explanations = reasonSummary([...(result.reasons || []), ...(result.missing || [])]);
    if (explanations.length) {
      const list = node('ul',null,'stage-reasons');
      for (const explanation of explanations) list.append(node('li',explanation));
      panel.append(list);
    }
    const time = (key === 'verification' && assessment.verification_evaluated_at) || assessment.evaluated_at;
    if (time) panel.append(node('p',`Evaluated ${time}`,'stage-timestamp'));
    const digest = result.fingerprint || assessment.evidence_input_sha256;
    if (digest) {
      const row = node('div',null,'fingerprint');
      const copy = node('button','Copy fingerprint');
      copy.type = 'button';
      copy.onclick = execute(async () => {
        await navigator.clipboard.writeText(digest);
        copy.textContent = 'Copied';
      });
      row.append(node('span',result.fingerprint ? 'Stage fingerprint' : 'Evidence fingerprint'),node('code',`${digest.slice(0,12)}…${digest.slice(-8)}`),copy);
      panel.append(row);
    }
    const technical = node('details',null,'stage-technical');
    const facts = node('div');
    technical.append(node('summary','Technical details'),facts);
    fields(facts, {'Recorded status':result.status,'Reason codes':result.reasons,'Applicability code':context?.code,'Missing prerequisites':result.missing,
      'Recorded mode':result.mode || 'Not recorded','Next steps':assessment.next_steps});
    panel.append(technical);
  }
  const tabs = entries.map(([key,title],i) => {
    const tab = node('button');
    tab.type = 'button'; tab.id = `pipeline-stage-${i+1}`;
    tab.setAttribute('role','tab'); tab.setAttribute('aria-controls','stage-details');
    tab.append(node('span',`E${i+1}`,'pipeline-step'),node('strong',title),node('span',statusLabel(assessment?.[key]?.status),'pipeline-status'));
    if (applicability[key]?.code === 'OBSERVATION_UTC_UNAVAILABLE') tab.lastElementChild.textContent += ' · UTC time unavailable';
    tab.onclick = () => activate(i);
    tab.onkeydown = event => {
      const target = {ArrowLeft:(i+4)%5,ArrowRight:(i+1)%5,Home:0,End:4}[event.key];
      if (target !== undefined) { event.preventDefault(); activate(target,true); }
    };
    return tab;
  });
  byId('stages').replaceChildren(...tabs);
  panel.setAttribute('role','tabpanel'); panel.tabIndex = 0;
  activate(0);
}

async function selectEvent(id) {
  const drawer = byId('incident-drawer');
  clearDetail();
  byId('drawer-facts').replaceChildren(node('p','Loading evidence…','rs-skeleton'));
  if (!drawer.open) drawer.showModal();
  let detail;
  try { detail = await request(`${endpoint()}/event/${id}`); }
  catch (error) { byId('drawer-facts').textContent = error.message; throw error; }
  selected = id;
  const event = detail.event, investigation = detail.investigation;
  fields(byId('incident'), {'Event class':event.kind, 'Provenance':event.source_provenance, 'Source':event.source_ip,
    'Destination':event.target_ip, 'Detection reason':event.detection_reason, 'Detection method':event.detection_method,
    'Threshold':event.threshold_value, 'Observed value':event.observed_value, 'Evidence reference':event.source_ref || event.event_id,
    'Related cases':investigation.I2_history?.related_incidents, 'Missing information':investigation.I5_report?.missing_information});
  fields(byId('history'), {'Address history':investigation.I2_history, 'Identity and reputation':investigation.I3_reputation});
  ResilientUI.charts(byId('history-chart'), [{title:'Recorded IP activity by hour',source:'AICI related-event timeline',values:ResilientUI.hourly(investigation.I4_timeline?.events,row => row.timestamp)}]);
  fields(byId('report-data'), {'Evidence and explanation':investigation.I1_explanation, 'History':investigation.I2_history,
    'Findings and next steps':investigation.I5_report, 'Review provenance':investigation.I6_feedback});
  renderPipeline(detail.assessment,detail.assessment_applicability,detail.assessment_scope);
  for (const id of ['copy','export','drawer-investigation','drawer-decisions']) byId(id).disabled = false;
  fields(byId('drawer-facts'), {'Event':event.signature,'Source':event.source_ip,'Provenance':event.source_provenance,
    'Reason':event.detection_reason,'Evidence':event.source_ref || event.event_id});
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
  byId('nav-toggle').hidden = false;
  selectedDataset = currentLocalChoice();
  clearDetail(); renderReplayControls(); show('overview');
});
byId('disconnect').onclick = execute(async () => {
  try { if (session) await request(endpoint(),{method:'DELETE'}); }
  finally {
    session = ''; token = ''; clearDetail(); byId('demo-cases').replaceChildren(); byId('demo-progress').textContent = '';
    measuredResults = null;
    byId('measured-experiments').textContent = 'Loading measured results…';
    latestState = null; selectedDataset = null; validatedDataset = null; presentationReports.clear();
    clearUpload();
    for (const id of ['overview-charts','analytics-charts','labels']) byId(id).replaceChildren();
    byId('labels').hidden = true;
    byId('nav-toggle').hidden = true;
    for (const id of ['metrics','timeline','feed','analytics-data','counts']) byId(id).replaceChildren();
    for (const key of ['processed','remaining','rejected','duplicates']) byId(`kpi-${key}`).textContent = '—';
    byId('progress').value = 0; renderReplayControls();
    byId('workspace').hidden = true; byId('login').hidden = false; byId('disconnect').hidden = true;
  }
});
for (const button of document.querySelectorAll('[data-view]')) {
  button.prepend(ResilientUI.icon(button.dataset.view));
  button.onclick = () => show(button.dataset.view);
}
byId('nav-toggle').onclick = () => { navigationCollapsed = !navigationCollapsed; show(view); };
byId('event-filter').oninput = renderFeed;
byId('event-kind').onchange = renderFeed;
byId('drawer-investigation').onclick = () => { byId('incident-drawer').close(); show('investigation'); };
byId('drawer-decisions').onclick = () => { byId('incident-drawer').close(); show('decisions'); };
byId('dataset').onchange = () => { selectedDataset = currentLocalChoice(); clearUpload(); renderReplayControls(); };
byId('load').onclick = execute(async () => {
  const choice = currentLocalChoice();
  if (!choice) return;
  selectedDataset = choice;
  clearUpload();
  renderReplayControls();
  await replaceSession(() => send('/api/sessions',{dataset:choice.key.slice(6)}),choice);
  await refresh();
});

function clearUpload() {
  pendingFile = null;
  byId('file').value = '';
  byId('upload-file').textContent = 'No file selected';
  byId('upload-submit').disabled = true;
}

function stageUpload(file) {
  if (!file) return;
  if (!/\.(csv|json|jsonl)$/i.test(file.name) || file.size === 0 || file.size > 2*1024*1024) {
    clearUpload();
    selectedDataset = currentLocalChoice();
    byId('notice').textContent = 'Choose a non-empty CSV, JSON or JSONL file no larger than 2 MiB.';
    renderReplayControls();
    return;
  }
  const choice = {key:`upload:${++uploadSequence}`,label:file.name};
  pendingFile = {file,choice};
  selectedDataset = choice;
  byId('dataset').selectedIndex = -1;
  byId('notice').textContent = '';
  byId('upload-file').textContent = `${file.name} · awaiting validation`;
  byId('upload-submit').disabled = false;
  renderReplayControls();
}

byId('file').onchange = () => stageUpload(byId('file').files[0]);
const dropZone = byId('drop-zone');
dropZone.ondragover = event => { event.preventDefault(); dropZone.classList.add('drag-over'); };
dropZone.ondragleave = () => dropZone.classList.remove('drag-over');
dropZone.ondrop = event => {
  event.preventDefault();
  dropZone.classList.remove('drag-over');
  if (event.dataTransfer.files.length !== 1) { byId('notice').textContent = 'Drop one dataset file at a time.'; return; }
  stageUpload(event.dataTransfer.files[0]);
};
byId('upload').onsubmit = execute(async () => {
  if (!pendingFile) return;
  const candidate = pendingFile;
  await replaceSession(() => request('/api/uploads',{method:'POST',headers:{'X-Filename':candidate.file.name},body:candidate.file}),candidate.choice);
  if (pendingFile === candidate) clearUpload();
  await refresh();
});
for (const button of document.querySelectorAll('[data-action]')) button.onclick = execute(async () => {
  const action = button.dataset.action;
  if (['start','resume'].includes(action) && (!selectedDataset || selectedDataset.key !== validatedDataset?.key)) return;
  if (action === 'reset' || action === 'start') clearDetail();
  if (session) await render(await send(`${endpoint()}/control`,{action}),session);
});
byId('speed').onchange = execute(async () => {
  if (session) await render(await send(`${endpoint()}/control`,{action:'speed',speed:Number(byId('speed').value)}),session);
});
byId('demo').onclick = execute(async () => {
  byId('demo-cases').replaceChildren();
  const choice = {key:'local:presentation',label:'ARDB presentation · Synthetic'};
  byId('dataset').value = 'presentation';
  selectedDataset = choice;
  clearUpload();
  await replaceSession(() => send('/api/sessions',{dataset:'presentation'}),choice);
  await render(await send(`${endpoint()}/control`,{action:'start'}),session);
});
byId('demo-reset').onclick = execute(async () => {
  presentationReports.clear();
  await render(await send(`${endpoint()}/control`,{action:'reset'}),session);
});
byId('fullscreen').onclick = async () => {
  const presentation = byId('presentation');
  if (presentation.classList.contains('fullscreen-fallback')) {
    presentation.classList.remove('fullscreen-fallback');
    return;
  }
  if (document.fullscreenElement) {
    await document.exitFullscreen().catch(() => {});
    return;
  }
  try { await presentation.requestFullscreen(); }
  catch (_) { presentation.classList.add('fullscreen-fallback'); }
};
byId('exit-demo').onclick = () => {
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  byId('presentation').classList.remove('fullscreen-fallback');
  show('overview');
};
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
  if (!session || busy || pollTask) return;
  pollTask = refresh().catch(error => { byId('notice').textContent = error.message; });
  try { await pollTask; } finally { pollTask = null; }
}, 1000);
