// Clients (PRD-018): what each named client would negotiate with this server, simulated from
// the scan. The page answers, in order: who connects and who does not (and why); what each gets
// (version, suite, group, forward secrecy, post-quantum); then the profiles' provenance.
import { h, toCSV, fmtCalDay } from '../dom.js';
import { api } from '../api.js';
import { button } from '../ui.js';
import { stackBar } from '../viz.js';

const plural = (n, one, many) => `${n} ${n === 1 ? one : many || `${one}s`}`;
const FAMILY = { browser: 'Browsers', mobile: 'Mobile platforms', runtime: 'Runtimes', library: 'Libraries', legacy: 'Legacy clients' };
const FAMILY_ORDER = ['browser', 'mobile', 'runtime', 'library', 'legacy'];

/** One line for the Summary: "22 of 24 clients connect · 6 with post-quantum key exchange · 2 fail". */
export function clientsLine(sims) {
  const ok = sims.filter((c) => c.connects);
  const parts = [`${ok.length} of ${sims.length} clients connect`];
  const pq = ok.filter((c) => c.pq).length;
  if (pq) parts.push(`${pq} with post-quantum key exchange`);
  const noFs = ok.filter((c) => !c.forwardSecrecy).length;
  if (noFs) parts.push(`${noFs} without forward secrecy`);
  return parts.join(' · ');
}

function outcomeBar(sims) {
  const ok = sims.filter((c) => c.connects);
  return stackBar([
    { n: ok.filter((c) => c.pq).length, label: 'connect with post-quantum key exchange', tone: 'good' },
    { n: ok.filter((c) => !c.pq && c.forwardSecrecy).length, label: 'connect with forward secrecy', tone: 'ok' },
    { n: ok.filter((c) => !c.forwardSecrecy).length, label: 'connect without forward secrecy', tone: 'attention' },
    { n: sims.length - ok.length, label: 'cannot connect', tone: 'problem' },
  ]);
}

const shortSuite = (s) => (s || '').replace(/^TLS_/, '').replace(/_WITH_/, ' ').replace(/_/g, '-');

// A root program's planned rule on CA keys (Chrome, Edge, Apple, Windows) that is set to stop, or may
// stop, a client that connects today. at is the evaluation time: the words are the evaluation's.
// "will": the rule covers every chain the server gives named clients; "may": only some of them, and
// which one the client gets is the server's choice.
function trustEnding(c, at) {
  if (!c.connects || !c.trustEnds) return null;
  const later = c.trustEnds > (at || '').slice(0, 10);
  return { day: c.trustEnds, later, will: later && c.trustEndsAll };
}

function trustBadge(c, at) {
  const t = trustEnding(c, at);
  if (!t) return null;
  const day = fmtCalDay(t.day);
  const text = t.will ? `set to stop connecting ${day}` : t.later ? `may fail from ${day} (planned)` : `may fail since ${day}`;
  return h('span', { class: 'badge b-warn', title: c.note }, '⚠ ', text);
}

function row(c, at) {
  if (!c.connects) {
    return h('tr', { class: 'cl-row cl-fail' },
      h('td', { class: 'cl-name' }, h('b', null, c.name), h('div', { class: 'sub' }, c.released)),
      h('td', { colspan: 4, class: 'cl-why' }, h('span', { class: 'badge b-bad' }, 'Cannot connect'), ' ', c.why));
  }
  const tone = c.pq ? 'good' : c.forwardSecrecy ? 'ok' : 'warn';
  return h('tr', { class: `cl-row cl-${tone}` },
    h('td', { class: 'cl-name' }, h('b', null, c.name), h('div', { class: 'sub' }, c.released)),
    h('td', { class: 'nowrap' }, h('span', { class: `badge ${c.version === 'TLSv1.3' ? 'b-good' : c.version === 'TLSv1.2' ? 'b-neutral' : 'b-warn'}` }, c.version)),
    h('td', null, h('code', { title: c.suite }, shortSuite(c.suite)), c.decided === 'client' ? h('span', { class: 'lvltag', title: 'The server follows the client’s order' }, 'client order') : null),
    h('td', { class: 'nowrap' }, c.group ? h('span', { class: c.pq ? 'cl-pq' : '' }, c.pq ? '⬢ ' : '', c.group, c.helloRetry ? h('span', { class: 'lvltag', title: 'The client’s first key share did not match: one extra round trip' }, 'retry') : null) : h('span', { class: 'muted' }, 'static RSA')),
    h('td', { class: 'cl-flags' },
      h('span', { class: `badge ${c.forwardSecrecy ? 'b-good' : 'b-warn'}` }, c.forwardSecrecy ? 'forward secrecy' : 'no forward secrecy'),
      c.pq ? h('span', { class: 'badge b-good' }, 'post-quantum') : null,
      c.defaultCertificate ? h('span', { class: 'badge b-warn', title: c.note }, 'default certificate') : null,
      trustBadge(c, at)));
}

// The clients that connect today and will (or may) stop on a date to come, grouped by date and
// certainty, earliest first: [{ day, will, list }].
function stopping(sims, at) {
  const groups = [];
  for (const c of sims) {
    const t = trustEnding(c, at);
    if (!t || !t.later) continue;
    let g = groups.find((x) => x.day === t.day && x.will === t.will);
    if (!g) groups.push(g = { day: t.day, will: t.will, list: [] });
    g.list.push(c);
  }
  return groups.sort((a, b) => a.day.localeCompare(b.day) || Number(b.will) - Number(a.will));
}

const stoppingLine = (g) => `${plural(g.list.length, 'client')} ${g.will ? (g.list.length === 1 ? 'is set to stop' : 'are set to stop') : 'may stop'} connecting on ${fmtCalDay(g.day)}`;

function csv(ctx, sims) {
  const rows = sims.map((c) => [c.name, c.released, c.connects ? 'connects' : 'cannot connect', c.version || '', c.suite || '', c.group || '',
    c.connects ? (c.forwardSecrecy ? 'yes' : 'no') : '', c.connects ? (c.pq ? 'yes' : 'no') : '', c.why || c.note || '']);
  api.downloadBlob(`${ctx.stem}-clients.csv`, toCSV(['client', 'released', 'outcome', 'version', 'suite', 'group', 'forward secrecy', 'post-quantum', 'note'], rows), 'text/csv');
}

/** The Clients tab. ctx: { ev, stem } */
export function clientsView(ctx) {
  const sims = ctx.ev.clients || [];
  const wrap = h('div', { class: 'report clients' });
  if (!sims.length) {
    wrap.appendChild(h('section', { class: 'card' }, h('h2', null, 'Clients'),
      h('p', { class: 'muted' }, 'No simulation for this scan: it predates client simulation, or its protocol and suite stages did not run. Re-evaluate (More → Re-evaluate) or scan again.')));
    return wrap;
  }
  const failing = sims.filter((c) => !c.connects);
  const at = ctx.ev.evaluatedAt;
  const bar = outcomeBar(sims);
  const state = { only: false };
  const head = h('section', { class: 'card', 'aria-labelledby': 'cl-h' },
    h('div', { class: 'cfg-head' }, h('h2', { id: 'cl-h' }, failing.length ? `${plural(failing.length, 'client')} cannot connect` : 'Every client connects'),
      h('div', { class: 'row' },
        h('label', { class: 'row small' }, h('input', { type: 'checkbox', checked: state.only, onchange: (e) => { state.only = e.target.checked; paint(); } }), ' Only clients that fail or lose forward secrecy'),
        button('CSV', () => csv(ctx, sims), 'secondary', { class: 'btn btn-secondary btn-sm' }))),
    h('p', { class: 'std-lede' }, clientsLine(sims), '. Simulated from what this scan enumerated and each client’s published defaults; nothing was sent to the server. ',
      h('a', { href: '#/help?topic=clients' }, 'How clients are simulated')),
    bar.bar, bar.legend,
    failing.length ? h('div', { class: 'stdchips' }, failing.map((c) => h('span', { class: 'stdchip stdchip-bad', title: c.why },
      h('span', { class: 'stdchip-glyph', 'aria-hidden': 'true' }, '✕'), h('span', { class: 'stdchip-name' }, c.name)))) : null,
    ...stopping(sims, at).map((g) => h('div', { class: 'cl-stopping' },
      h('p', { class: 'cl-stopping-head' }, h('b', null, stoppingLine(g)),
        g.will ? ': their browser or operating system plans to stop trusting a CA key on the chain. '
          : ': their browser or operating system plans to stop trusting a CA key on one of the chains this server sends, and the server chooses which one a client gets. ',
        h('a', { href: '#/help?topic=clients' }, 'Why')),
      h('div', { class: 'stdchips' }, g.list.map((c) => h('span', { class: 'stdchip stdchip-warn', title: c.note },
        h('span', { class: 'stdchip-glyph', 'aria-hidden': 'true' }, '!'), h('span', { class: 'stdchip-name' }, c.name)))))));
  wrap.appendChild(head);
  const body = h('div');
  const paint = () => {
    body.replaceChildren(...FAMILY_ORDER.map((fam) => {
      const list = sims.filter((c) => c.family === fam && (!state.only || !c.connects || !c.forwardSecrecy));
      if (!list.length) return null;
      return h('section', { class: 'card cl-group', 'aria-labelledby': `cl-${fam}` },
        h('h2', { id: `cl-${fam}` }, FAMILY[fam]),
        h('div', { class: 'tablewrap' }, h('table', { class: 'cl-table' },
          h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Client'), h('th', { scope: 'col' }, 'Version'), h('th', { scope: 'col' }, 'Cipher suite'), h('th', { scope: 'col' }, 'Key exchange'), h('th', { scope: 'col' }, 'Properties'))),
          h('tbody', null, list.map((c) => row(c, at))))));
    }).filter(Boolean));
  };
  paint();
  wrap.appendChild(body);
  return wrap;
}

/** The Summary's clients card. */
export function clientsCard(ctx) {
  const sims = ctx.ev.clients || [];
  if (!sims.length) return null;
  const failing = sims.filter((c) => !c.connects);
  const go = (e) => { e.preventDefault(); ctx.goTab('clients'); };
  const bar = outcomeBar(sims);
  return h('section', { class: 'card clcard', 'aria-labelledby': 'clcard-h' },
    h('div', { class: 'cfg-head' }, h('h2', { id: 'clcard-h' }, clientsLine(sims)), h('a', { href: '#', class: 'xlink', onclick: go }, 'Client by client')),
    bar.bar, bar.legend,
    failing.length ? h('p', { class: 'cl-failing' }, h('b', null, 'Cannot connect: '), failing.map((c) => c.name).join(', '), '.') : null,
    ...stopping(sims, ctx.ev.evaluatedAt).map((g) => h('p', { class: 'cl-failing' },
      h('b', null, `${g.will ? 'Stop' : 'May stop'} connecting on ${fmtCalDay(g.day)}: `), g.list.map((c) => c.name).join(', '), '.')));
}
