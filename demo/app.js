'use strict';
const at = (s) => new Date((s + 4 * 3600) * 1000).toISOString().slice(11, 19);
const size = (n) => (n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : n > 1e3 ? (n / 1e3).toFixed(1) + ' kB' : n + ' B');

const overview = async () => {
  const o = await api('overview'), W = 1000, H = 150, w = W / o.traffic.length, max = Math.max(...o.traffic);
  const chart = h('svg', { viewBox: `0 0 ${W} ${H + 22}`, role: 'img', 'aria-label': 'Packets over time. Markers show alerts.' }, o.traffic.map((v, i) => h('rect', { x: i * w, width: w - 1, y: H - (v / max) * 120, height: (v / max) * 120, fill: o.marks[i] ? '#ff8f5c' : '#2f5f98' }, h('title', { text: `${at(o.first + i * o.step)}, ${v} packets, ${o.marks[i]} alerts` }))), [0, 0.25, 0.5, 0.75].map((x) => h('text', { x: x * W, y: H + 16, text: at(o.first + x * (o.last - o.first)) })));
  const pick = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true, onchange: async (e) => { const f = e.target.files[0]; if (!f) return; const url = await new Promise((r) => { const x = new FileReader(); x.onload = () => r(x.result); x.readAsDataURL(f); }); try { await api('change', { file: url.split(',')[1] || '', name: f.name }); await window.refresh(); } catch (x) { fail(x); } } });
  return [stats([['Packets', o.packets.toLocaleString()], ['Conversations', o.flows], ['Alerts', o.alerts, 'high'], ['Damaged packets', Object.values(o.problems).reduce((a, b) => a + b, 0)], ['Time to inspect', o.took + ' s']]),
    h('div', { class: 'grid' }, panel('Traffic, with alerts marked', [chart, h('p', { class: 'small muted' }, h('span', { css: { color: '#ff8f5c' }, text: '■ ' }), `At least one alert. Each bar is ${o.step} seconds of ${o.name}.`)], { cls: 'c8', extra: DEMO ? null : [pick, h('button', { class: 'btn', onclick: () => pick.click(), text: 'Open a capture' })] }),
      panel('Protocols', Object.entries(o.protocols).sort((a, b) => b[1] - a[1]).map(([k, v]) => h('div', { class: 'stack' }, h('div', { class: 'row small' }, k.toUpperCase(), h('span', { class: 'muted', text: v.toLocaleString() })), h('div', { class: 'meter' }, h('i', { css: { width: (v / o.packets) * 100 + '%' } })))), { cls: 'c4' }),
      panel('Most serious alerts', alertTable((await api('alerts')).slice(0, 6), (a) => { location.hash = 'alerts/' + a.id; }), { cls: 'c7', flush: true }),
      o.checked && panel('Checked against TShark and Suricata', table(['Check', 'Tripline', 'Reference'], Object.entries(o.checked).map(([k, v]) => [k[0].toUpperCase() + k.slice(1), ...[v.tripline, v.reference].map((x) => h('span', { class: v.agree ? 'ok' : 'critical', text: Array.isArray(x) ? `${x.length} rules` : x.toLocaleString() }))])), { cls: 'c5', flush: true }))];
};
const alertTable = (list, go) => table(['Time', 'Severity', 'Alert', 'From', 'To'], list.map((a) => [at(a.time), sev(a.severity), a.title, a.src, a.dst]), (i) => go(list[i]));

const dump = (a) => {
  const bytes = (a.bytes.match(/../g) || []).map((x) => parseInt(x, 16)), hot = (i) => a.marks.some(([s, e]) => i + a.start >= s && i + a.start < e);
  const run = (from, to, f) => { const out = []; let text = '', lit = null; for (let i = from; i < to; i++) { if (lit !== null && hot(i) !== lit) { out.push(lit ? h('mark', { text }) : text); text = ''; } lit = hot(i); text += f(bytes[i], i); } out.push(lit ? h('mark', { text }) : text); return out; };
  const pre = h('pre', { tabindex: 0, 'aria-label': 'Packet bytes with the match marked' });
  for (let i = 0; i < bytes.length; i += 16) { const end = Math.min(i + 16, bytes.length); pre.append((i + a.start).toString(16).padStart(6, '0') + '  ', ...run(i, end, (b) => b.toString(16).padStart(2, '0') + ' '), ' '.repeat((16 - (end - i)) * 3 + 1), ...run(i, end, (b) => (b > 31 && b < 127 ? String.fromCharCode(b) : '.')), '\n'); }
  return pre;
};
const alerts = async (id) => {
  const list = await api('alerts'), box = h('div', { class: 'c6' });
  const show = (a) => box.replaceChildren(panel(a.title, [h('div', { class: 'row' }, sev(a.severity), h('span', { class: 'muted', text: `Rule ${a.sid}` })), h('p', { text: a.reason }), kv([['From', a.src], ['To', a.dst], ['First seen', at(a.time)], ['Last seen', at(a.last)], ['Times', a.count], ['Packet', a.packet]]), a.bytes ? [h('h3', { text: 'What matched' }), dump(a)] : h('p', { class: 'muted small', text: 'This was found from behaviour over time, so there is no single packet to show.' })]));
  show(list.find((a) => String(a.id) === id) || list[0]);
  return h('div', { class: 'grid' }, panel(`${list.length} alerts, most serious first`, alertTable(list, show), { cls: 'c6', flush: true }), box);
};

const map = async () => {
  const g = await api('graph'), W = 1100, H = 620, busyOnes = (list, n) => { const load = (ip) => g.links.reduce((s, l) => s + (l.a === ip || l.b === ip ? l.count : 0), 0); return [...list].sort((a, b) => (b.level ? 1 : 0) - (a.level ? 1 : 0) || load(b.ip) - load(a.ip)).slice(0, n); };
  const inside = busyOnes(g.nodes.filter((n) => n.inside), 20).sort((a, b) => a.ip.localeCompare(b.ip, 'en', { numeric: true })), outside = busyOnes(g.nodes.filter((n) => !n.inside), 20).sort((a, b) => a.ip.localeCompare(b.ip, 'en', { numeric: true }));
  const place = {}; inside.forEach((n, i) => { place[n.ip] = [300, 30 + (i + 0.5) * ((H - 40) / inside.length), n]; }); outside.forEach((n, i) => { place[n.ip] = [800, 30 + (i + 0.5) * ((H - 40) / outside.length), n]; });
  const info = h('div', {}, h('p', { class: 'muted', text: 'Choose a machine to see who it talked to.' })), lines = [], svg = h('svg', { viewBox: `0 0 ${W} ${H}`, role: 'group', 'aria-label': 'Which machines talked to each other' }, h('text', { x: 300, y: 16, 'text-anchor': 'middle', text: 'Office' }), h('text', { x: 800, y: 16, 'text-anchor': 'middle', text: 'Outside' }));
  for (const l of g.links) { const [a, b] = [place[l.a], place[l.b]]; if (!a || !b) continue; const local = a[0] === b[0], risky = a[2].level && b[2].level, p = h('path', { d: local ? `M${a[0]} ${a[1]} C${a[0] - 190} ${a[1]} ${b[0] - 190} ${b[1]} ${b[0]} ${b[1]}` : `M${a[0]} ${a[1]} C550 ${a[1]} 550 ${b[1]} ${b[0]} ${b[1]}`, fill: 'none', stroke: risky ? '#ff8f5c' : '#3c4762', 'stroke-width': Math.min(6, 1 + Math.log10(1 + l.bytes) / 2), 'stroke-opacity': risky ? 0.9 : 0.55 }); lines.push([l, p]); svg.append(p); }
  for (const [ip, [x, y, n]] of Object.entries(place)) {
    const pick = () => { lines.forEach(([l, p]) => p.setAttribute('stroke-opacity', l.a === ip || l.b === ip ? 1 : 0.08)); const mine = g.links.filter((l) => l.a === ip || l.b === ip).sort((a, b) => b.bytes - a.bytes); info.replaceChildren(h('div', { class: 'stack' }, h('div', { class: 'row' }, h('h3', { text: ip }), n.level ? sev(n.level) : h('span', { class: 'ok', text: 'No alerts' })), table(['Talked to', '#Times', '#Data'], mine.map((l) => [l.a === ip ? l.b : l.a, l.count, size(l.bytes)])))); };
    svg.append(h('g', { tabindex: 0, role: 'button', 'aria-label': `${ip}${n.level ? ', has alerts' : ''}`, onclick: pick, onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } }, css: { cursor: 'pointer' } }, h('rect', { x: x - 8, y: y - 8, width: 16, height: 16, fill: n.level ? `var(--${n.level})` : n.inside ? '#5ca8ff' : '#aab4ca' }), h('text', { x: n.inside ? x + 16 : x + 16, y: y + 4, text: ip, css: { 'paint-order': 'stroke', stroke: '#11151f', 'stroke-width': '4px' } })));
  }
  return h('div', { class: 'grid' }, panel('Who talked to whom', [svg, h('p', { class: 'small muted', text: 'Orange lines join two machines that both appear in alerts. Up to 20 machines are drawn on each side.' })], { cls: 'c8' }), panel('Machine', info, { cls: 'c4' }));
};
const flows = async () => { const f = await api('flows'); return panel(`Conversations (${f.length} shown, those with alerts first)`, table(['Started', 'From', 'To', 'Service', 'Detail', 'State', '#Sent', '#Received', '#Packets', '#Alerts'], f.map((x) => [at(x.first), `${x.client}:${x.cport}`, `${x.server}:${x.port}`, (x.app || x.proto).toUpperCase(), h('span', { css: { 'overflow-wrap': 'anywhere' }, text: x.detail }), x.state === 'new' && x.proto !== 'tcp' ? '' : x.state, size(x.up), size(x.down), x.packets, x.alerts ? h('strong', { class: 'high', text: x.alerts }) : 0])), { flush: true }); };
const ruleView = async () => {
  const r = await api('rules'), area = h('textarea', { rows: 22, spellcheck: 'false', 'aria-label': 'Rules', readonly: !!DEMO }); area.value = r.text;
  return h('div', { class: 'grid' }, panel('Rules in use', table(['Severity', 'Rule', '#Alerts'], r.rules.map((x) => [sev(x.severity), x.msg, x.hits]), (i) => { const p = area.value.indexOf('sid:' + r.rules[i].sid); area.focus(); area.setSelectionRange(area.value.lastIndexOf('\n', p) + 1, (area.value.indexOf('\n', p) + 1 || area.value.length + 1) - 1); }), { cls: 'c5', flush: true }),
    panel('Rule file', [area, DEMO ? h('p', { class: 'muted small', text: 'Run the application on your computer to edit rules and test them on the capture.' }) : h('div', { class: 'row' }, h('button', { class: 'btn go', onclick: (e) => busy(e.currentTarget, async () => { document.querySelector('.error')?.remove(); const o = await api('change', { rules: area.value }); await window.refresh(); document.querySelector('main').prepend(h('p', { role: 'status', text: `The capture was inspected again with your rules: ${o.alerts} alerts.` })); }), text: 'Test on this capture' }), h('span', { class: 'muted small', text: 'A mistake is explained with its line number, and the working rules stay in use.' }))], { cls: 'c7' }));
};
start('Tripline', { overview: ['Overview', overview], alerts: ['Alerts', alerts], map: ['Network map', map], flows: ['Conversations', flows], rules: ['Rules', ruleView] });
