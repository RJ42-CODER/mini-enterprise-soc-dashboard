'use strict';

const {spawn} = require('node:child_process');
const {readFile, writeFile} = require('node:fs/promises');
const {join} = require('node:path');
const assert = require('node:assert/strict');
const env = process.env;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function waitFor(label, check) {
  const until = Date.now() + 15000;
  while (Date.now() < until) {
    try { if (await check()) return; } catch {}
    await sleep(100);
  }
  throw new Error(`Timed out: ${label}`);
}

async function main() {
  const chrome = spawn(env.RS_BROWSER, ['--headless=new','--no-first-run','--disable-background-networking',
    '--disable-component-update','--disable-sync','--no-proxy-server',
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', '--remote-debugging-port=0',
    `--user-data-dir=${env.RS_PROFILE}`, 'about:blank'], {windowsHide:true,stdio:'ignore'});
  let ws;
  try {
    let port;
    await waitFor('DevTools port', async () => {
      port = (await readFile(join(env.RS_PROFILE,'DevToolsActivePort'),'utf8')).split('\n')[0];
      return port;
    });
    const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    ws = new WebSocket(targets.find(item => item.type === 'page').webSocketDebuggerUrl);
    await new Promise((resolve,reject) => { ws.addEventListener('open',resolve); ws.addEventListener('error',reject); });
    let sequence = 0;
    const waiting = new Map(), errors = [];
    ws.onmessage = event => {
      const message = JSON.parse(event.data);
      if (message.method === 'Runtime.exceptionThrown') errors.push(message.params.exceptionDetails.text);
      if (waiting.has(message.id)) { waiting.get(message.id)(message); waiting.delete(message.id); }
    };
    const send = (method, params={}) => new Promise((resolve,reject) => {
      const id = ++sequence;
      waiting.set(id,message => message.error ? reject(new Error(message.error.message)) : resolve(message.result));
      ws.send(JSON.stringify({id,method,params}));
    });
    const run = async expression => {
      const reply = await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,userGesture:true});
      if (reply.exceptionDetails) throw new Error(reply.exceptionDetails.text);
      return reply.result.value;
    };
    const click = selector => run(`document.querySelector(${JSON.stringify(selector)}).click(); true`);
    const sizes = [[1920,1080],[1366,768],[1280,720],[390,844]];
    const size = (width,height) => send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:false});
    async function screen(name) {
      if (env.RS_CHECK_JOURNEY === '1' && name.startsWith('resilient-')) return;
      const result = await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});
      await writeFile(join(env.RS_OUTPUT,name+'.png'),Buffer.from(result.data,'base64'));
    }
    async function layouts(label, selector) {
      for (const [width,height] of sizes) {
        await size(width,height); await sleep(120);
        const measure = await run(`(() => {const item=document.querySelector(${JSON.stringify(selector)}); return [document.documentElement.clientWidth,document.documentElement.scrollWidth,item?.getBoundingClientRect().width||0]})()`);
        assert(measure[1] <= measure[0]+1 && measure[2] > 0 && measure[2] <= width, `${label} ${width}: ${measure}`);
        console.log(`${label}: ${width}x${height} fits`);
      }
    }
    await send('Runtime.enable');
    await size(1366,768);
    await send('Page.navigate',{url:`http://127.0.0.1:${env.RS_OP_PORT}/`});
    await waitFor('SOC assets',() => run("Boolean(window.ResilientUI && document.querySelector('#btn-banner-auth'))"));
    await click('#btn-banner-auth');
    await run(`document.querySelector('#modal-token-input').value=${JSON.stringify(env.RS_OP_TOKEN)}; true`);
    await click('#modal-btn-save-token');
    await waitFor('authorized dashboard',() => run("document.querySelector('#operational-observations').textContent.includes('RESPONDING') && getComputedStyle(document.querySelector('#unauth-banner')).display==='none'"));
    await layouts('Operational overview', '#operational-charts');
    await size(1366,768);
    await run('scrollTo(0,450); true'); await sleep(160);
    assert(await run("scrollY>0 && document.querySelector('.soc-topbar').getBoundingClientRect().top===0 && document.querySelector('.soc-sidebar').getBoundingClientRect().top===0"));
    await run('scrollTo(0,0); true'); await sleep(160);
    await click('#sidebar-toggle-btn');
    assert(await run("getComputedStyle(document.querySelector('.soc-sidebar')).display==='none'"));
    await click('#sidebar-toggle-btn');
    await sleep(200);
    await screen('resilient-operational');
    if (env.RS_CHECK_JOURNEY === '1') {
      await click('#nav-alerts');
      await waitFor('Isolated alert displayed',()=>run("!!Array.from(document.querySelectorAll('.alert-item-card button')).find(b=>b.textContent==='Inspect Alert')"));
      const governed = env.RS_CHECK_GOVERNED_RESPONSE === '1';
      await run(governed
        ? "Array.from(document.querySelectorAll('.alert-item-card')).find(card=>card.textContent.includes('AUTHENTICATION OBSERVATION')).querySelector('button').click(); true"
        : "Array.from(document.querySelectorAll('.alert-item-card button')).find(b=>b.textContent==='Inspect Alert').click(); true");
      await waitFor('Alert journey control',()=>run("!document.querySelector('#alert-journey').disabled"));
      await click('#alert-journey');
      await waitFor('Operational result bound',()=>run("document.querySelector('#operational-stages').children.length===5 && document.querySelector('#operational-journey-overview').innerText.includes('journey-browser-fixture')"));
      assert(await run("document.querySelector('#operational-stage-details').innerText.includes('No trusted sensor registry')"));
      if (governed) {
        assert(await run("document.querySelector('#operational-journey-overview').innerText.includes('does not establish sustained brute force')"));
        await click('#operational-journey form button');
        await click('#modal-close-alert-detail');
        await click('#nav-investigations');
        await waitFor('Threshold incident displayed',()=>run("Array.from(document.querySelectorAll('.incident-item-card')).some(card=>card.innerText.includes('Brute Force'))"));
        await run("Array.from(document.querySelectorAll('.incident-item-card')).find(card=>card.innerText.includes('Brute Force')).querySelector('button').click(); true");
        await waitFor('Exact policy proposal',()=>run("document.querySelector('#inc-policy-assessed').textContent==='AUTH_THROTTLE'"));
        await click('#inc-tab-response');
        await run("window.confirm=()=>true; true");
        await click('#btn-wf-request-block');
        await waitFor('Exact request denied',()=>run("document.querySelector('#operational-journey').open && document.querySelector('#operational-journey-overview').innerText.includes('DENIED') && document.querySelector('#operational-journey-overview').innerText.includes('rate_per_minute')"));
        assert(await run("document.querySelector('#operational-stages').innerText.includes('Unverified')"));
        assert(await run("document.querySelector('#operational-stage-details').innerText.includes('fixture-portal')"));
        await screen('phase16-operational-journey');
        await run("document.querySelector('#operational-journey-overview').scrollIntoView({block:'start',behavior:'instant'}); true");
        await screen('phase16-exact-proposal');
        await click('#operational-journey form button');
        await click('#nav-actions');
        await waitFor('Pending implementation is historical',()=>run("document.querySelector('#all-actions-body').textContent.includes('Pending Implementation') && document.querySelector('#all-actions-body').textContent.includes('Denied') && document.querySelector('#actions-temp-controls-badge').textContent==='0 Active'"));
        await run("document.querySelector('#all-actions-body').scrollIntoView({block:'center',behavior:'instant'}); true");
        await sleep(250);
        await screen('phase16-response-lifecycle');
      } else if (env.RS_CHECK_AUTH_REVIEW === '1') {
        assert(await run("document.querySelector('#operational-journey-overview').innerText.includes('does not establish sustained brute force')"));
        await screen('phase15-operational-journey');
        await click('#operational-stages-stage-5');
        assert(await run("document.querySelector('#operational-stage-details').innerText.includes('No independent live outcome verification')"));
        await run("document.querySelector('#operational-journey-overview').scrollIntoView({block:'start'}); true");
        await screen('phase15-operational-evidence');
        await click('#operational-journey form button');
        await waitFor('Decision Journey closed',()=>run("!document.querySelector('#operational-journey').open"));
        await click('#modal-close-alert-detail');
        await click('#nav-investigations');
        await waitFor('Isolated investigation displayed',()=>run("!!document.querySelector('.incident-item-card button')"));
        await click('.incident-item-card button');
        await waitFor('Policy details',()=>run("document.querySelector('#inc-policy-response').textContent==='LOG_MONITOR'"));
        await click('#inc-tab-response');
        assert(await run("document.querySelector('#modal-alert-detail').hidden && document.querySelector('#inc-policy-desc').textContent.includes('Review failed authentication') && document.querySelector('#inc-policy-assessed').textContent==='LOG_MONITOR' && document.querySelector('#inc-policy-capability-badge').textContent==='Passive review only' && document.querySelector('#btn-wf-request-block').disabled"));
        await run("document.querySelector('#inc-policy-card').scrollIntoView({block:'center',behavior:'instant'}); true");
        await waitFor('Policy card visible',()=>run("(()=>{const rect=document.querySelector('#inc-policy-card').getBoundingClientRect();return rect.height>0 && rect.top>60 && rect.bottom<innerHeight})()"));
        await screen('phase15-operational-response');
      } else {
        await screen('phase14-operational-journey');
      }
    }

    await send('Page.navigate',{url:`http://127.0.0.1:${env.RS_LAB_PORT}/`});
    await waitFor('Research assets',() => run("Boolean(window.ResilientUI && document.querySelector('#login'))"));
    await run(`document.querySelector('#token').value=${JSON.stringify(env.RS_LAB_TOKEN)}; document.querySelector('#login').requestSubmit(); true`);
    await waitFor('Research login',() => run("!document.querySelector('#workspace').hidden"));
    await click('[data-view=decisions]');
    assert(await run("document.querySelector('#stage-details').textContent.includes('Select a replayed event')"));
    await click('[data-view=replay]');
    assert(await run("document.querySelector('[data-action=start]').disabled && document.querySelector('#metadata').textContent==='None'"));
    await click('[data-view=presentation]');
    await click('#demo');
    await waitFor('Three computed cases',() => run("document.querySelector('#demo-cases').children.length===3 && document.querySelector('#presentation-progress').value===30"));
    const outcomes = await run("document.querySelector('#demo-cases').innerText");
    for (const expected of ['Simulated safe success','Protected target denied','Simulated harmful outcome','Pending · no outcome observations supplied']) assert(outcomes.includes(expected));
    await click('#demo-cases article:nth-child(2) details summary');
    assert(await run("document.querySelector('#demo-cases article:nth-child(2)').innerText.includes('Independent outcome observations were not supplied')"));
    await click('#demo-cases article:nth-child(2) details summary');
    await layouts('Slot C2', '#demo-cases');
    await size(1280,720);
    await click('#fullscreen');
    await waitFor('Fullscreen controls',() => run("document.fullscreenElement?.id==='presentation' || document.querySelector('#presentation').classList.contains('fullscreen-fallback')"));
    console.log(`Presentation display: ${await run("document.fullscreenElement ? 'native fullscreen' : 'viewport fallback'")}`);
    assert(await run("Array.from(document.querySelectorAll('#demo-cases article')).every(card=>card.scrollWidth<=card.clientWidth+1)"));
    await screen('resilient-slot-c2');
    await click('#fullscreen');
    await waitFor('Exit fullscreen',() => run("!document.fullscreenElement && !document.querySelector('#presentation').classList.contains('fullscreen-fallback')"));
    await click('#demo-reset');
    await waitFor('Presentation reset',() => run("document.querySelector('#presentation-progress').value===0"));
    await click('#demo');
    await waitFor('Restarted presentation',() => run("document.querySelector('#presentation-progress').value===30"));
    await click('#exit-demo');
    await layouts('Research overview','#overview-charts');
    await size(1366,768);
    const before = await run("document.querySelector('#lab-navigation').getBoundingClientRect().top");
    await run('scrollTo(0,600); true'); await sleep(170);
    assert(await run(`scrollY>0 && Math.abs(document.querySelector('#lab-navigation').getBoundingClientRect().top-${before})<2 && document.querySelector('.top').getBoundingClientRect().top===0`));
    await run('scrollTo(0,0); true'); await sleep(170); await screen('resilient-research');
    await click('#timeline > button');
    await waitFor('Investigation drawer',() => run("document.querySelector('#incident-drawer').open && document.querySelector('#stages').children.length===5"));
    await click('#drawer-decisions');
    for (let i=1;i<=5;i++) {
      await click(`#pipeline-stage-${i}`);
      assert(await run(`document.querySelector('#pipeline-stage-${i}').getAttribute('aria-selected')==='true' && Boolean(document.querySelector('#stage-details h2'))`));
      await click('#stage-details details summary');
      assert(await run("document.querySelector('#stage-details details').open && document.querySelector('#stage-details').innerText.includes('Reason codes')"));
    }
    await click('#pipeline-stage-1');
    await run("Object.defineProperty(navigator.clipboard,'writeText',{value:async value=>window.copiedFingerprint=value}); true");
    await click('.fingerprint button');
    await waitFor('Full fingerprint copied',() => run("/^[0-9a-f]{64}$/.test(window.copiedFingerprint) && document.querySelector('.fingerprint code').textContent.includes('…')"));
    await layouts('Decision pipeline','#stages');
    await size(1366,768); await screen('resilient-decisions');
    await click('[data-view=replay]');
    await run(`(() => {const f={source_ip:'192.0.2.90',target_ip:'198.51.100.90',packet_count:6,flow_duration_ms:120}; const d=new DataTransfer(); d.items.add(new File([JSON.stringify([f,f,{}])],'browser-validation.json',{type:'application/json'})); document.querySelector('#drop-zone').dispatchEvent(new DragEvent('drop',{dataTransfer:d,cancelable:true,bubbles:true})); return true})()`);
    assert(await run("document.querySelector('[data-action=start]').disabled && document.querySelector('#selected-dataset').textContent==='browser-validation.json' && document.querySelector('#metadata').textContent.includes('ARDB')"));
    await click('#upload-submit');
    await waitFor('Uploaded second dataset validated',()=>run("!document.querySelector('[data-action=start]').disabled && document.querySelector('#metadata').textContent.includes('browser-validation.json')"));
    await click('[data-action=start]');
    await waitFor('Only validated second dataset replayed',()=>run("document.querySelector('#kpi-processed').textContent==='1' && document.querySelector('#kpi-remaining').textContent==='0' && document.querySelector('#kpi-rejected').textContent==='2' && document.querySelector('#kpi-duplicates').textContent==='1' && document.querySelector('#feed').textContent.includes('192.0.2.90')"));
    await run("const opts=document.querySelector('#dataset'); opts.value='presentation'; opts.dispatchEvent(new Event('change')); true");
    assert(await run("document.querySelector('[data-action=start]').disabled && document.querySelector('#metadata').textContent.includes('browser-validation.json')"));
    await click('#load');
    await waitFor('Switch back validates before playback',()=>run("!document.querySelector('[data-action=start]').disabled && document.querySelector('#kpi-remaining').textContent==='30'"));
    await layouts('Replay Lab','#feed');
    await size(1366,768);
    assert(await run("document.querySelector('.replay-stream').getBoundingClientRect().left > document.querySelector('.replay-console').getBoundingClientRect().right"));
    await screen('resilient-replay');
    if (env.RS_CHECK_PUBLIC === '1') {
      await run(`(()=>{const list=document.querySelector('#dataset'); list.value=Array.from(list.options).find(item=>item.textContent.includes('Afternoon-DDos')).value; list.dispatchEvent(new Event('change')); return true})()`);
      await click('#load');
      await waitFor('CICIDS validated',()=>run("document.querySelector('#metadata').textContent.includes('Afternoon-DDos')"));
      await click('[data-action=start]');
      await waitFor('Normal record replayed',()=>run("Array.from(document.querySelectorAll('#feed button')).some(b=>b.textContent==='NORMAL_FLOW')"));
      await click('[data-action=pause]');
      await waitFor('Normal flow paused',()=>run("document.querySelector('#replay-state').textContent.startsWith('Paused')"));
      const publicDigest = async signature => {
        await run(`Array.from(document.querySelectorAll('#feed button')).find(item=>item.textContent===${JSON.stringify(signature)}).click(); true`);
        await waitFor(`${signature} selected`,()=>run("document.querySelector('#incident-drawer').open && !document.querySelector('#drawer-decisions').disabled"));
        await click('#drawer-decisions');
        await click('#pipeline-stage-1');
        const digest = await run("document.querySelector('#stage-details .fingerprint code').textContent");
        await click('#pipeline-stage-2');
        assert(await run("document.querySelector('#stage-details').innerText.includes('no verified UTC offset')"));
        await click('#stage-details details summary');
        assert(await run("document.querySelector('#stage-details').innerText.includes('MALFORMED_INPUT')"));
        await click('[data-view=replay]');
        return digest;
      };
      const normal = await publicDigest('NORMAL_FLOW');
      await run("const speed=document.querySelector('#speed'); speed.value='20'; speed.dispatchEvent(new Event('change')); true");
      await waitFor('Replay speed acknowledged',()=>run('latestState.speed===20 && !busy'));
      await click('[data-action=resume]');
      await waitFor('Anomalous record replayed',()=>run("Array.from(document.querySelectorAll('#feed button')).some(b=>b.textContent==='ANOMALOUS_FLOW_RATE')"));
      await click('[data-action=pause]');
      await waitFor('Anomalous flow paused',()=>run("document.querySelector('#replay-state').textContent.startsWith('Paused')"));
      assert.notEqual(normal,await publicDigest('ANOMALOUS_FLOW_RATE'));
      console.log('Actual CICIDS normal and anomalous selections display different evidence fingerprints and the same missing-UTC applicability.');
    }
    await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
    assert(await run("matchMedia('(prefers-reduced-motion: reduce)').matches && parseFloat(getComputedStyle(document.querySelector('#replay')).animationDuration) <= .001"));
    if (env.RS_CHECK_EXPERIMENT === '1') {
      await click('[data-view=analytics]');
      await waitFor('Measured experiment results rendered',()=>run("document.querySelector('#measured-experiments').querySelectorAll('table').length===4"));
      assert(await run("document.querySelector('#measured-experiments').innerText.includes('Not evaluable') && document.querySelector('#measured-experiments').innerText.includes('3,000 events in 300 holdout cases')"));
      assert(await run("['14/214 (6.54%)','170/214 (79.44%)','184,264','2.70%','4.96%','duplicate-evidence family'].every(value=>document.querySelector('#measured-experiments').innerText.includes(value))"));
      console.log('Verified Phase 11 measured analytics and its unavailable baseline indicator.');
    }
    if (env.RS_CHECK_JOURNEY === '1') {
      await click('[data-view=replay]');
      await run("document.querySelector('#dataset').value='analyst-journey';document.querySelector('#dataset').dispatchEvent(new Event('change')); true");
      await click('#load');
      await waitFor('Development journey loaded',()=>run("document.querySelector('#metadata').textContent.includes('shared identity') && !busy"));
      await click('[data-action=start]');
      await waitFor('Journey replay complete',()=>run("document.querySelector('#replay-state').textContent.startsWith('Complete') && !busy"));
      await click('[data-view=overview]');
      await click('#timeline > button');
      await waitFor('Journey drawer',()=>run("!document.querySelector('#drawer-decisions').disabled"));
      await click('#drawer-decisions');
      await click('#pipeline-stage-2');
      assert(await run("document.querySelector('#stage-details').innerText.includes('shared') && document.querySelector('#journey-overview').innerText.includes('Hypothetical positive response')"));
      const milestone = env.RS_CHECK_GOVERNED_RESPONSE === '1' ? 'phase16' : env.RS_CHECK_AUTH_REVIEW === '1' ? 'phase15' : 'phase14';
      await size(1366,900); await screen(milestone+'-synthetic-journey');
      await run("document.querySelector('#journey-overview .rs-charts').scrollIntoView({block:'center'}); true");
      if (milestone === 'phase14') await screen(milestone+'-synthetic-comparison');
      console.log('Verified operational and shared-identity Decision Journeys.');
    }
    assert.deepEqual(errors,[]);
    console.log('Verified empty states, sticky navigation, all three cases, five pipeline panels, clipboard, dataset validation guard, upload replay and reduced motion.');
  } finally {
    ws?.close();
    chrome.kill();
    await sleep(400);
  }
}

main().catch(error=>{console.error(error);process.exitCode=1;});
