'use strict';
(() => {
const stages = {
  evidence_reliability: 'Evidence reliability', source_attribution: 'Source attribution',
  action_proportionality: 'Action proportionality', dry_run_authorization: 'Dry-run authorization',
  verification: 'Independent verification'
};
const reasonText = {
  TRUSTED_PROVENANCE_BINDING_REQUIRED:'Stored records lack independently bound research provenance. Passive investigation remains available.',
  AUTH_NO_VALIDATION_CONTEXT:'No trusted sensor registry or independent authentication context was supplied.',
  INTEGRITY_HASH_MISSING:'No sensor-issued payload integrity measurement was available.',
  PROVENANCE_MISSING:'Sensor provenance was not independently established.',
  CORROBORATION_NONE:'No independent authenticated corroboration was available.',
  FRESHNESS_MISSING_TIMESTAMP:'The record lacks a usable reported observation time.',
  FRESHNESS_VALID:'The reported observation time was within the freshness bound; its origin is still assessed separately.',
  NO_VALIDATION_CONTEXT:'No trusted source-ownership records were supplied.',
  UPSTREAM_DEFERRED:'The upstream assessment deferred the proposed action.',
  LIVE_OUTCOME_UNVERIFIED:'No independent live outcome verification was performed.',
  PROTECTED_OPERATIONAL_TARGET:'The configured infrastructure protection vetoes this request.',
  INCIDENT_TARGET_MISMATCH:'The requested target differs from the incident evidence.',
  INCIDENT_EVIDENCE_REQUIRED:'Attach the response request to the incident that supports it.',
  RESEARCH_AUTHORIZATION_REQUIRED:'The research prerequisites for this disruptive proposal are incomplete.',
  UNSUPPORTED_RESEARCH_ACTION:'The research engine has no authorizable contract for this action type.',
  INVALID_ACTION_PARAMETERS:'The proposal is missing required parameters or contains an unsupported combination.',
  CAPABILITY_UNVERIFIED:'No current, independently verified enforcement capability was supplied.',
  RELIABILITY_INSUFFICIENT:'Evidence reliability is insufficient for a disruptive action.',
  MALFORMED_INPUT:'The engine could not assess the supplied evidence in its current form.',
  SHARED_ADDRESS:'The observed IP is shared. The evidence does not identify an exclusive owner or source.',
  ATTRIBUTION_INSUFFICIENT:'The proposal cannot proceed without stronger attribution.',
  AUTHORIZATION_WITHDRAWN:'A matching authorization was withdrawn.',
  AUTH_VERIFIED_HMAC:'The registered sensor authentication check passed.',
  CORROBORATION_INDEPENDENT_MULTI_SENSOR:'Independent registered evidence supports the observation bundle.',
  POLICY_MISSING:'No trusted policy was supplied for this proposal.',
  OBSERVATIONS_NOT_SUPPLIED:'Independent outcome observations were not supplied, so E5 cannot verify an outcome.',
  PROTECTED_TARGET:'Trusted protection rules reject disruption of this target.',
  PROTECTED_SERVICE_DISRUPTION:'Independent synthetic observations corroborate harm to a protected service.',
  SIMULATED_SAFE_OUTCOME:'The observed synthetic interval met the verification requirements.',
  UPSTREAM_DISPROPORTIONATE:'The proportionality assessment did not support this proposal.',
  SAFETY_PREREQUISITES_MISSING:'Required safety information is missing.',
  DRY_RUN_PREREQUISITES_SATISFIED:'The proposal met the requirements for dry-run authorization only.',
  EVIDENCE_INSUFFICIENT:'The evidence did not meet the reliability requirement.',
  E1_INSUFFICIENT:'The evidence reliability finding cannot support source attribution.',
  CONFLICTING_ASSOCIATIONS:'Supplied asset associations do not identify one consistent source.',
  AUTHORIZATION_MISSING:'No matching independent approval is available.',
  AUTHORIZATION_DENIED:'An applicable approval record denies the proposal.',
  ASSOCIATION_MISSING:'No trusted asset association was supplied for this source.',
  ACTIVITY_BINDING_REQUIRED:'A trusted link between the source and the activity is required.'
};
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

function renderPipeline(strip, panel, assessment, applicability = {}, scope = null, journey = null) {
  const entries = Object.entries(stages);
  const operational = journey?.provenance === 'OPERATIONAL_RECORD';
  const checks = ['Sensor authenticity, integrity, freshness and independent corroboration',
    'Binding between evidence, observation time and asset identity', 'Response scope, policy and disruption risks',
    'Dry-run proposal eligibility and applicable approval',
    operational ? 'Independent observation of a defensive action and its impact' : 'Independent observations of a simulated outcome'];
  const next = ['Verify source records, sensor identity and time.', 'Seek independent, time-bound ownership or proxy evidence.',
    'Review prerequisites, affected users and service dependencies.', 'Confirm current authority and scope before any separate review.',
    operational ? 'Use independent outcome measurements in any separate live verification review.'
      : 'Check whether independent, in-scope simulation observations exist.'];
  function activate(index, focus = false) {
    const [key,title] = entries[index];
    const result = assessment?.[key];
    const context = applicability[key];
    tabs.forEach((tab,i) => { tab.setAttribute('aria-selected',String(i === index)); tab.tabIndex = i === index ? 0 : -1; });
    if (focus) tabs[index].focus();
    panel.setAttribute('aria-labelledby',tabs[index].id);
    const missingUtc = operational && index === 1 && !journey.observation_utc_available &&
      result?.reasons?.includes('MALFORMED_INPUT');
    panel.replaceChildren(node('h2',title),node('p',missingUtc
      ? 'Attribution requires a usable observation time. A SOC receipt time cannot substitute for it.'
      : context?.explanation || result?.explanation || 'No pipeline assessment is available for this record.','stage-summary'));
    panel.append(node('p',`Checks: ${checks[index]}`),node('p',`Next investigation step: ${next[index]}`));
    if (!result) return;
    if (scope) panel.append(node('p',scope.kind === 'CASE_BUNDLE'
      ? `Assessment scope: complete ${scope.observation_count}-observation case bundle.`
      : scope.kind === 'INCIDENT_BUNDLE' ? `Assessment scope: ${scope.observation_count} stored alerts from the selected incident.`
      : 'Assessment scope: selected record only.','stage-timestamp'));
    const parameters = node('div');
    const evidence = journey?.evidence || [];
    const checked = [
      {'Observed records':evidence.length || null,'Distinct event IDs':new Set(evidence.map(row=>row.event_id)).size || null,
       ...(operational ? {'Authenticated ingestion receipts':journey.ingestion_receipt_count ?? evidence.filter(row=>row.authenticated_ingestion_receipt).length,
         'Reported sensors':journey.reported_sensors ?? [...new Set(evidence.map(row=>row.sensor_id).filter(Boolean))]}
         : {'Trusted fixture freshness bound (s)':journey?.freshness_seconds,'Required independent sources':journey?.minimum_sources})},
      {'Observed sources':[...new Set(evidence.map(row=>row.source_ip).filter(Boolean))], 'Address role':journey?.address_role},
      {'Proposed response':journey?.proposal,[operational ? 'Trusted target protection' : 'Target protected in fixture']:journey?.protected,'Recorded dependencies':journey?.dependencies},
      {'Evaluation mode':result.mode,'Proposed response':journey?.proposal,[operational ? 'Verified approval for a disruptive proposal' : 'Fixture approval supplied']:journey?.approval_supplied},
      {'Observation mode':operational ? 'Live outcome review unavailable' : result.mode,'Verification time':assessment.verification_evaluated_at,
       ...(operational ? {'Independent live outcome observations':'Unavailable'} : {'Submitted simulation references':journey?.simulation_references})}
    ];
    const passed = (result.reasons || []).filter(code => ['AUTH_VERIFIED_HMAC','INTEGRITY_HASH_VERIFIED','FRESHNESS_VALID',
      'CORROBORATION_INDEPENDENT_MULTI_SENSOR','IDENTITY_BOUND','PREREQUISITES_SATISFIED','DRY_RUN_PREREQUISITES_SATISFIED',
      'SIMULATED_SAFE_OUTCOME'].includes(code));
    const unresolved = reasonSummary([...(result.missing || []), ...(result.reasons || []).filter(code=>!passed.includes(code))]);
    fields(parameters,{...checked[index],'Documented passing checks':passed.length ? passed.map(code=>reasonText[code] || statusLabel(code)) : null,
      'Failed or unavailable parameters':unresolved.length ? unresolved : result.missing,
      'Decision input references':evidence.map(row=>row.event_id)});
    panel.append(parameters);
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
      copy.onclick = async () => {
        await navigator.clipboard.writeText(digest);
        copy.textContent = 'Copied';
      };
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
    tab.type = 'button'; tab.id = `${strip.id === "stages" ? "pipeline" : strip.id}-stage-${i+1}`;
    tab.setAttribute('role','tab'); tab.setAttribute('aria-controls',panel.id);
    tab.append(node('span',`E${i+1}`,'pipeline-step'),node('strong',title),node('span',statusLabel(assessment?.[key]?.status),'pipeline-status'));
    if (applicability[key]?.code === 'OBSERVATION_UTC_UNAVAILABLE') tab.lastElementChild.textContent += ' · UTC time unavailable';
    tab.onclick = () => activate(i);
    tab.onkeydown = event => {
      const target = {ArrowLeft:(i+4)%5,ArrowRight:(i+1)%5,Home:0,End:4}[event.key];
      if (target !== undefined) { event.preventDefault(); activate(target,true); }
    };
    return tab;
  });
  strip.replaceChildren(...tabs);
  panel.setAttribute('role','tabpanel'); panel.tabIndex = 0;
  activate(0);
}

function renderOverview(target, detail) {
  if (!target) return;
  target.replaceChildren();
  const {event, journey, investigation} = detail;
  if (!event) return;
  const operational = journey?.provenance === 'OPERATIONAL_RECORD';
  const review = journey?.response_review;
  const auth = {FAILURE_OBSERVED:'A failure was observed. This record does not establish sustained brute force.',
    THRESHOLD_SUPPORTED:'The reported count reached the reported threshold within the recorded window. Intent and provenance remain separate.',
    PATTERN_UNVERIFIED:'The reported signature does not have sufficient count, threshold and window information to establish a pattern.'};
  const facts = node('div');
  fields(facts, {'Incident':event.incident_id, 'Selected event':event.event_id,
    'Source class':operational ? 'Stored operational observation. Independent sensor provenance unverified.' : journey?.provenance,
    'Signature':event.signature,'Detection trigger':event.detection_reason,'Threshold':event.threshold_value,
    ...(operational ? {'Reported signature':event.reported_signature, 'Detection method':event.detection_method,
      'Observed value':event.observed_value,'Observation window (s)':event.measurement_window_seconds,
      'Reported sensor':event.sensor_id,'Reported observation time':event.reported_timestamp,'SOC receipt time':event.ingested_at,
      'SOC ingestion receipt':event.authenticated_ingestion_receipt ? 'Agent request accepted. Sensor signature unavailable.' : 'Unavailable',
      ...(event.authentication_finding ? {'Authentication finding':auth[event.authentication_finding]} : {})} : {}),
    'Source':event.source_ip,'Destination':event.target_ip,[operational ? 'Trusted asset association' : 'Fixture asset association']:journey?.fixture_asset,
    'Ownership':journey?.ownership,'Proposed response':journey?.proposal,
    [operational ? 'Trusted target protection' : 'Protected target in fixture']:journey?.protected,
    [operational ? 'Verified business dependencies' : 'Business dependencies in fixture']:journey?.dependencies,
    'Repeated event records':journey?.evidence ? journey.evidence.length-new Set(journey.evidence.map(item=>item.event_id)).size : null,
    'Missing evidence':investigation?.I5_report?.missing_information,
    ...(review ? {'Existing policy suggestion':review.policy_suggestion,
      'Research response status':statusLabel(journey?.governed_review?.state || review.authorization_status),
      'Response eligibility':reasonSummary(journey?.governed_review?.gate_reasons),
      'Missing proposal parameters':journey?.governed_review?.missing_parameters?.map(statusLabel),
      'Missing for disruptive response':review.missing_for_disruptive_action,
      'Recommended analyst action':review.recommended_action} : {})});
  target.append(facts);
  for (const [title,value] of [['Original recorded evidence',journey?.evidence],['Related events',investigation?.I4_timeline?.events]]) {
    const detail = node('details'); detail.append(node('summary',title),node('pre',display(value))); target.append(detail);
  }
  const result = detail.assessment || detail.advisory;
  if (typeof journey?.illustrative_positive === 'boolean') {
    const comparison = node('div',null,'rs-charts');
    for (const [title,text] of [
      ['Illustrative alert-only policy', journey.illustrative_positive ? 'Hypothetical positive response based only on a reported malicious verdict.' : 'No hypothetical positive response.'],
      ['Evidence-aware framework',`${statusLabel(result?.dry_run_authorization?.status)}. ${reasonSummary(result?.source_attribution?.reasons).join(' ')} A disruptive action against a shared address could affect other users. Continue passive investigation and obtain independent ownership evidence.`]
    ]) {
      const card=node('section',null,'rs-chart'); card.append(node('h3',title),node('p',text)); comparison.append(card);
    }
    target.append(comparison);
  } else {
    target.append(node('p','Recommendation: continue read-only investigation and check missing evidence. This view provides no live containment permission.'));
  }
}

window.DecisionJourney = {renderPipeline, reasonSummary, renderOverview};
})();
