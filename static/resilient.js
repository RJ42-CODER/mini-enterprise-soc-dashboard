(() => {
  'use strict';
  const reduce = matchMedia('(prefers-reduced-motion: reduce)');
  const history = new WeakMap();
  const animation = new WeakMap();
  const element = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text != null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  };
  function count(node, value) {
    if (!node || !Number.isSafeInteger(value)) return;
    const old = animation.get(node);
    if (old?.value === value && (old.frame || node.textContent === String(value))) return;
    if (old) cancelAnimationFrame(old.frame);
    const start = /^\d+$/.test(node.textContent) ? Number(node.textContent) : 0;
    const step = {value, frame:0};
    animation.set(node, step);
    if (reduce.matches || start === value) { node.textContent = String(value); return; }
    const at = performance.now();
    function tick(now) {
      const ratio = Math.min(1, (now-at)/220);
      node.textContent = String(Math.round(start+(value-start)*(1-(1-ratio)**3)));
      step.frame = ratio < 1 && node.isConnected ? requestAnimationFrame(tick) : 0;
    }
    step.frame = requestAnimationFrame(tick);
  }
  function charts(target, sections) {
    if (!target) return;
    const signature = JSON.stringify(sections);
    if (history.get(target) === signature && target.childElementCount) return;
    history.set(target, signature);
    const cards = sections.map(({title, source, values}) => {
      const card = element('section', null, 'rs-chart');
      card.append(element('h3', title), element('small', source, 'rs-source'));
      const entries = Object.entries(values || {}).filter(([,value]) => Number.isFinite(value) && value > 0).slice(0,12);
      if (!entries.length) { card.append(element('p','No records in this view.', 'rs-empty')); return card; }
      const list = element('ul', null, 'rs-bars');
      const max = Math.max(...entries.map(([,value]) => value));
      for (const [label,value] of entries) {
        const row = element('li');
        row.dataset.tone = label.toLowerCase();
        const bar = element('progress');
        bar.max = max;
        bar.value = value;
        bar.setAttribute('aria-label', `${label}: ${value}`);
        row.append(element('span',label),bar,element('strong',value));
        list.append(row);
        if (!reduce.matches && bar.animate) bar.animate([{opacity:.45},{opacity:1}],{duration:260});
      }
      card.append(list);
      return card;
    });
    target.replaceChildren(...cards);
  }
  function hourly(items, stamp) {
    const bins = new Map();
    for (const row of items || []) {
      const hour = stamp(row)?.match(/^\d{4}-\d{2}-\d{2}T\d{2}/)?.[0];
      if (hour) bins.set(hour, (bins.get(hour) || 0)+1);
    }
    return Object.fromEntries([...bins.entries()].sort(([a],[b]) => a.localeCompare(b)).slice(-8));
  }
  const paths = {
    overview:'M3 3h7v7H3z M14 3h7v4h-7z M3 14h7v7H3z M14 11h7v10h-7z',
    replay:'M4 5h16v14H4z M10 9l5 3-5 3z', investigation:'M10 17a7 7 0 1 1 0-14 7 7 0 0 1 0 14z M15 15l6 6',
    identity:'M8 8a4 4 0 1 1 8 0 4 4 0 0 1-8 0z M4 21v-2a5 5 0 0 1 5-5h6a5 5 0 0 1 5 5v2z',
    decisions:'M3 5h4v4H3z M10 10h4v4h-4z M17 15h4v4h-4z M7 7h5v3 M14 12h5v3',
    report:'M6 3h9l4 4v14H6z M14 3v5h5 M9 12h7 M9 16h7', analytics:'M4 3v17h16 M8 16v-5 M13 16V8 M18 16V5',
    topology:'M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4H6v4 M12 12h6v4',
    presentation:'M3 4h18v13H3z M12 17v4 M8 21h8 M10 8l5 3-5 3z',
    safe:'M12 3l8 3v5c0 4-3 8-8 10-5-2-8-6-8-10V6z M8 12l3 3 5-6',
    denied:'M12 3l8 3v5c0 4-3 8-8 10-5-2-8-6-8-10V6z M8 12h8',
    harm:'M12 3l10 17H2z M12 9v5 M12 17h.01'
  };
  function icon(name) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns,'svg');
    for (const [key,value] of Object.entries({viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':'1.65',
      'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true',class:'rs-icon'})) svg.setAttribute(key,value);
    const path = document.createElementNS(ns,'path');
    path.setAttribute('d',paths[name]); svg.append(path);
    return svg;
  }
  window.ResilientUI = {count, charts, hourly, icon};
})();
