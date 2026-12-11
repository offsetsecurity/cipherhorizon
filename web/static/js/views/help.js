// Help (UX-REVIEW-008 S4): how to use CipherHorizon and how it judges, in one place with a
// contents list. Reference material moved here from About; About now says only what the product is.
import { h } from '../dom.js';
import { api } from '../api.js';
import { LEVELS, levelClass } from '../charts.js';
import { citations, button } from '../ui.js';
import { inventoryScriptsBlock, collectDialog } from '../guide.js';

const MEANING = {
  '-1': 'The scan could not establish what the endpoint supports, so no level is given rather than a guess.',
  0: 'The protocol in use cannot carry a post-quantum key exchange: a TLS endpoint without TLS 1.3, or an SSH server that speaks only SSH-1.',
  1: 'Only classical key exchange is offered (TLS 1.3 without a post-quantum group, or SSH without a hybrid method). Recorded traffic is exposed to harvest-now-decrypt-later.',
  2: 'A hybrid post-quantum key exchange is offered, but a current client does not end up using it.',
  3: 'A current client negotiates a hybrid post-quantum key exchange with this endpoint (for SSH, OpenSSH 10.6). Traffic recorded today is protected against a future quantum computer.',
  4: 'Post-quantum key exchange and post-quantum authentication: an ML-DSA certificate (presented, or held for clients that ask), or an ML-DSA SSH host key such as ssh-mldsa44-ed25519.',
};

const SOURCES = [
  ['FIPS 203 (ML-KEM)', 'https://csrc.nist.gov/pubs/fips/203/final'],
  ['FIPS 204 (ML-DSA)', 'https://csrc.nist.gov/pubs/fips/204/final'],
  ['NIST IR 8547: transition to post-quantum cryptography standards', 'https://csrc.nist.gov/pubs/ir/8547/final'],
  ['IANA TLS Supported Groups registry', 'https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8'],
  ['RFC 9325: recommendations for secure use of TLS', 'https://www.rfc-editor.org/rfc/rfc9325'],
  ['RFC 4253: the SSH transport layer protocol', 'https://www.rfc-editor.org/rfc/rfc4253'],
  ['RFC 9142: key exchange method updates and recommendations for SSH', 'https://www.rfc-editor.org/rfc/rfc9142'],
  ['RFC 10042: hybrid post-quantum key exchange with ML-KEM in SSH', 'https://www.rfc-editor.org/rfc/rfc10042'],
];
const DATES = [
  ['After 2030', 'RSA, ECDSA, EdDSA, Diffie-Hellman and ECDH are deprecated; 112-bit symmetric strength is disallowed.'],
  ['After 2035', 'Those public-key algorithms are disallowed.'],
  ['2 January 2030', 'Federal systems support TLS 1.3.'],
  ['31 December 2030', 'Federal high-value systems use post-quantum key establishment.'],
  ['31 December 2031', 'Federal high-value systems use post-quantum signatures.'],
];
const KIND_WORDS = { kex: 'Key exchange', 'host-key': 'Host keys', cipher: 'Ciphers', mac: 'MACs', compression: 'Compression' };

const code = (s) => h('code', null, s);
const cmd = (s) => h('pre', { class: 'help-cmd' }, s);

const TOPICS = [
  ['protocols', 'Protocols, and how each is judged'],
  ['scan', 'Scan a TLS endpoint'],
  ['ssh', 'Scan an SSH server'],
  ['machines', 'Inventory a machine'],
  ['import', 'Import a CBOM'],
  ['fixes', 'Fixes and renewals'],
  ['levels', 'Post-quantum readiness levels'],
  ['score', 'The TLS hygiene score'],
  ['strength', 'Classical strength'],
  ['baseline', 'The SSH baseline'],
  ['standards', 'Published standards'],
  ['clients', 'Client simulation'],
  ['limits', 'What is and is not checked'],
  ['charts', 'Charts and filtered lists'],
  ['server', 'Running the server'],
  ['cli', 'Command line and CI'],
  ['assistants', 'Assistants (MCP)'],
  ['sources', 'Sources'],
];

/** The standards catalogue's own contents line: it stays in view while the catalogue scrolls, and a
 *  name opens that standard (STRATEGY-004 U5). */
function stdJump(standards) {
  return h('nav', { class: 'help-std-jump', 'aria-label': 'Standards in this catalogue' }, standards.map((s) =>
    h('button', { type: 'button', class: 'jump-chip', onclick: () => {
      const d = document.getElementById(`std-${s.id}`);
      if (!d) return;
      d.open = true;
      d.scrollIntoView({ block: 'start', behavior: 'smooth' });
    } }, s.title)));
}

export async function render(root) {
  const [a, bl, sd] = await Promise.all([api.about().catch(() => ({})), api.sshBaselines().catch(() => null), api.standards().catch(() => null)]);
  root.appendChild(h('div', { class: 'page-head' },
    h('div', null, h('h1', null, 'Help'), h('div', { class: 'sub' }, 'How to use CipherHorizon, and how it reaches its verdicts.'))));

  const toc = h('nav', { class: 'help-toc', 'aria-label': 'Help topics' },
    h('ol', null, TOPICS.map(([id, title]) => h('li', null, h('a', { href: `#/help`, 'data-target': id, onclick: (e) => {
      e.preventDefault();
      document.getElementById(`help-${id}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } }, title)))));
  const sec = (id, title, ...body) => h('section', { class: 'card help-sec', id: `help-${id}`, 'aria-labelledby': `help-${id}-h` },
    h('h2', { id: `help-${id}-h` }, title), ...body);

  const body = h('div', { class: 'help-body' },
    sec('protocols', 'Protocols, and how each is judged',
      h('p', null, 'CipherHorizon scans the protocols that carry an organisation’s long-lived secrets: TLS today, SSH now, and IKE (VPN gateways) next. Each protocol has its own page in the menu, ',
        h('b', null, 'TLS endpoints'), ' and ', h('b', null, 'SSH servers'), ', and its own way of judging quality. One question is the same everywhere: is recorded traffic exposed to harvest-now-decrypt-later? That is the readiness level, L0 to L4.'),
      h('div', { class: 'tablewrap' }, h('table', { class: 'compact' },
        h('thead', null, h('tr', null, ['', 'TLS endpoints', 'SSH servers'].map((c) => h('th', { scope: 'col' }, c)))),
        h('tbody', null,
          h('tr', null, h('th', { scope: 'row' }, 'What a scan sends'), h('td', null, 'A few hundred short TLS handshakes, and one HTTP request for HSTS.'), h('td', null, 'A handful of key exchanges. Never a login.')),
          h('tr', null, h('th', { scope: 'row' }, 'Readiness'), h('td', null, 'L0 to L4, by TLS 1.3, its groups and the certificate.'), h('td', null, 'L0 to L4, by the key exchange and the host key.')),
          h('tr', null, h('th', { scope: 'row' }, 'Quality'), h('td', null, 'The TLS hygiene score, 0 to 100.'), h('td', null, 'Meets the SSH baseline, or the changes to make. No score.'))))),
      h('p', { class: 'text-2' }, 'No list, total or sort ever adds an SSH result to a TLS score: they answer different questions.')),
    sec('scan', 'Scan a TLS endpoint',
      h('p', null, 'Type an address on the Overview and press Enter, or use ', h('b', null, 'Add TLS endpoints'), ' on the TLS endpoints page, which also takes a name, tags and how the service starts TLS, and scans it straight away unless you untick ', h('i', null, 'Scan now'), '. An address is a host name or IP with an optional port (443 by default); a pasted URL is reduced to its host and port. The box shows ', h('i', null, 'Scan as TLS'), ' or ', h('i', null, 'Scan as SSH'), ' before it scans; click it to change.'),
      h('p', null, 'Mail, directory and database services that start in plain text are scanned through STARTTLS. It is chosen by port (25, 587, 143, 110, 21, 5222, 389 and 5432), by a scheme such as ', code('smtp://mail.example.com'),
        ', or when you add the endpoint (', h('i', null, 'How it starts TLS'), ').'),
      h('p', null, 'To add many at once, use ', h('b', null, 'TLS endpoints → Add TLS endpoints → Paste a list'), '. Each endpoint can be rescanned on a schedule from its page.'),
      h('p', null, h('b', null, 'Reading a report. '), 'The Summary leads with four figures (post-quantum readiness, the TLS hygiene score, the weakest classical strength and the certificate), then ', h('i', null, 'Fix first'), ', the three problems to fix first with the rest folded under them, a bar of every check’s result and a tile per area that opens it. Configuration is the one place to check the whole setup, in the order a reviewer reads it: protocols and cipher suites, the certificate chain, key exchange and signatures, revocation, protocol features, and every algorithm by class. Each TLS version is folded to one line that says whether it should be on and how its suites rate; select it to see its suites, or show every version at once. The row of chips at its top jumps to each, its dot showing that part’s state, and each part ends with the issues found in it. Select any certificate in the chain to open the whole X.509 document: its validity, its key and signature strength, every extension, decoded, and the PEM to copy or download.'),
      h('p', null, h('b', null, 'Reading the figures. '), 'A bar of bits runs from 0 to 256 over four bands (red under 80, amber to 111, grey to 127, green from 128), filled to the strength, with the bits in words beside it; a ring marks the weakest. A shield with a check is quantum-safe and one with a cross quantum-vulnerable; a question mark means no source classified it; a dot means there is no post-quantum question to ask. Every figure names its source when you hover it.'),
      h('p', { class: 'callout' }, h('b', null, 'Scan only systems you own or are authorised to test. '), 'A scan makes a few hundred short TLS handshakes to its target and contacts nothing else.')),
    sec('domain', 'Find endpoints from a domain',
      h('p', null, 'When you have a domain and not a list, use ', h('b', null, 'TLS endpoints → Find from a domain'), '. It lists the host names under the domain, resolves each, and tries ports 443, 8443 and 22 (and 25 on the domain’s mail servers) with one connection. Nothing is added or scanned until you choose names from the result.'),
      h('p', null, 'It looks in the certificates and endpoints this server already has, the domain’s DNS records, about 1,600 common labels, and a list you paste. Searching the public certificate logs usually finds the most names, and sends the domain name to an outside service, so an administrator turns it on first under ', h('a', { href: '#/settings' }, 'Settings'), '.'),
      h('p', { class: 'text-2' }, 'No source knows every name. The result says which place reported each one and what the search could not see; your own DNS zone, pasted as a list, is the complete answer.')),
    sec('ssh', 'Scan an SSH server',
      h('p', null, 'Type ', code('ssh://bastion.example.com'), ' or an address on port 22, or use ', h('b', null, 'SSH servers → Add SSH servers'), '. The report shows readiness, whether the server meets the SSH baseline (and the ', code('sshd_config'), ' lines that would make it), every check, the CBOM and history.'),
      h('p', null, h('b', null, 'Reading an SSH report. '), 'The Summary shows readiness, the baseline, the weakest classical strength and the host key, then ', h('i', null, 'Fix first'), ', whose first line is meeting the baseline. Configuration reads in a reviewer’s order: what a current client gets, the version and software, key exchange, host keys (a card per key), ciphers, MACs and compression, and the baseline. Every algorithm is a row with its bits bar, its post-quantum mark for key exchange and host keys, and whether the baseline allows it; a row that should be off says why beside the mark.'),
      h('p', null, h('b', null, 'What is sent. '), 'One connection reads the server’s identification and its algorithm lists. One more negotiates as OpenSSH 10.6 would and, when it can, runs the key exchange to the server’s reply and checks its signature. Then one key exchange per host key type fetches each key. Every connection ends before any key is used: no login, no channel, never a password.'),
      h('p', null, h('b', null, 'Readiness. '), 'L1 when no post-quantum hybrid key exchange is offered; L3 when OpenSSH 10.6’s client gets one (', code('mlkem768x25519-sha256'), ', or ', code('sntrup761x25519-sha512'),
        ', which is noted as not a NIST standard); L4 with a post-quantum host key; L0 for an SSH-1-only server.'),
      h('p', null, h('b', null, 'Fixing what it finds. '), 'The Configuration tab gives the ', code('sshd_config'), ' lines to copy: ', code('KexAlgorithms'), ', ', code('HostKeyAlgorithms'), ', ', code('Ciphers'), ', ', code('MACs'),
        ' and ', code('Compression'), '. Put them at the top of ', code('/etc/ssh/sshd_config'), ' (sshd uses the first value of each keyword), check with ', code('sshd -t'), ', reload sshd and scan again. OpenSSH 9.9 added ML-KEM key exchange and 10.0 made it the default.'),
      h('p', { class: 'text-2' }, 'Not checked: authentication (no login is attempted), the server software’s own vulnerabilities (its version is shown, not judged), and the size of group-exchange Diffie-Hellman groups.')),
    sec('machines', 'Inventory a machine',
      h('p', null, 'Two short scripts, PowerShell for Windows and shell for Linux, list a machine’s cryptographic software and certificates in a plain-text file you can read before uploading. They install nothing, change nothing, read no key material and make no network connection.'),
      h('div', { class: 'row' }, button('Step-by-step instructions', () => collectDialog(null), 'secondary')),
      inventoryScriptsBlock()),
    sec('import', 'Import a CBOM',
      h('p', null, 'A CycloneDX CBOM from another tool can be imported under ', h('b', null, 'Inventory → Add data'), '. You choose the system it belongs to. Imported facts are kept with their source and never overwrite what was observed.')),
    sec('fixes', 'Fixes and renewals',
      h('p', null, h('b', null, 'Fixes'), ' lists what your scans found, most serious first, one line per endpoint. Press ', h('b', null, 'Assign'),
        ' and say who will fix it and by when; a link to your own ticket is optional. That is the only thing you do.'),
      h('p', null, h('b', null, 'The scans do the checking. '), 'Every scan after that looks again. The fix reads ', h('i', null, 'Not fixed yet'), ' until a scan shows the problem gone, then ',
        h('i', null, 'Fixed, confirmed by the scan of'), ' that day. If someone undoes the change later, the next scan moves it to ', h('i', null, 'Came back'),
        ' at the top of the page. Nobody can mark a fix as done by hand. An endpoint with a fix assigned is scanned every day.'),
      h('p', null, h('b', null, 'Renewals'), ' lists every certificate your scanned endpoints serve, by the date it runs out. Assign a renewal the same way; it is done when a scan sees a newer certificate on every endpoint that served the old one. A certificate that changed with nobody assigned is listed too, until someone says it was expected.'),
      h('p', null, h('b', null, 'Not now. '), 'On a fix’s page, ', h('i', null, 'Put on hold'), ' takes a reason and a date, within a year. It comes back by itself on that date.'),
      h('p', { class: 'text-2' }, 'Approvals and change windows stay in your own ticket tool. To be told without opening this page, an administrator can set a webhook in Settings, Notifications.')),
    sec('levels', 'Post-quantum readiness levels',
      h('p', { class: 'text-2' }, 'The scale is this product’s own. Each fact behind a level comes from a standard and is shown with its evidence on the endpoint’s page.'),
      h('div', { class: 'readylist' }, LEVELS.slice().reverse().map(({ level, name, short }) =>
        h('div', { class: 'readylist-row' },
          h('span', { class: `badge lvbadge ${levelClass(level)}` }, h('b', null, short), ` ${name}`),
          h('p', null, MEANING[level])))),
      h('h3', null, 'The dates behind the scale'),
      h('p', { class: 'text-2' }, 'From NIST IR 8547 (final, October 2026). The last three rows are for United States federal systems, under Executive Order 14412 and OMB M-26-15; others use them as a yardstick.'),
      h('div', { class: 'tablewrap' }, h('table', { class: 'compact' },
        h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'When'), h('th', { scope: 'col' }, 'What'))),
        h('tbody', null, DATES.map(([when, what]) => h('tr', null, h('th', { scope: 'row', class: 'nowrap' }, when), h('td', null, what))))))),
    sec('score', 'The TLS hygiene score',
      h('p', null, 'A TLS endpoint’s score starts at 100 and takes off points for each finding on it: 40 for a critical one, 20 for high, 10 for medium, 4 for low. ',
        'Each distinct problem counts once. A critical finding limits the score to 29 and a high one to 74, so a serious problem cannot be averaged away.'),
      h('p', null, 'Bands: Excellent (90 and above), Good (75 to 89), Fair (55 to 74), Poor (30 to 54), Failing (below 30). Every point taken off is listed on the endpoint’s page with the finding it came from: open the TLS hygiene figure on a report’s Summary. In earlier versions the bands were called Strong, Sound, Fair, Weak and Broken: they were renamed so that Strong and Weak mean only a suite’s strength.'),
      h('p', { class: 'text-2' }, 'Post-quantum findings are not counted: the readiness level answers that separately, so an endpoint can score Excellent and still be exposed to harvest-now-decrypt-later. The weights are this product’s own choice, not a standard. SSH servers have no score: see the SSH baseline.')),
    sec('strength', 'Classical strength',
      h('p', null, 'Every algorithm, key and cipher suite shows how strong it is against today’s computers, in bits: about 2 to that power operations would break it. The numbers are NIST’s, computed the way NIST computes them: RSA and Diffie-Hellman by the General Number Field Sieve estimate (2048 bits gives 112, 3072 gives 128), elliptic curves at half their order (P-256 and X25519 give 128), AES by its key, hashes by their collision resistance.'),
      h('p', null, 'Every algorithm belongs to one of three classes. ', h('b', null, 'Asymmetric'), ' algorithms agree keys and sign (RSA, ECDHE, X25519, ML-KEM, ECDSA, ML-DSA); ', h('b', null, 'symmetric'), ' ones encrypt and authenticate the traffic (AES, ChaCha20, HMAC); ', h('b', null, 'hashes'), ' derive the session keys and sit inside signatures (SHA-256, SHA-384). The last part of a report’s Configuration, Every algorithm, by class, lists every algorithm the endpoint uses in its class, with its strength and its post-quantum status, the weakest marked.'),
      h('p', null, h('b', null, 'A cipher suite is as strong as its weakest part'), ': the cipher, the key exchange, the certificate key, the MAC and the hash that derives its keys. Each suite’s row shows every part as a cell with its bits, the weakest ringed. A hash is rated by how it is used: SHA-256 deriving keys is 256 bits, signing it is 128 (its collision resistance); the Inventory, which sees a hash without its use, gives the collision figure. It is '),
      h('ul', null, [
        [h('b', null, 'Insecure'), ' when a part is broken (no encryption, export, RC4, single DES, no authentication) or under 80 bits;'],
        [h('b', null, 'Weak'), ' from 80 to 111 bits, or with a 64-bit block cipher such as 3DES, or without forward secrecy;'],
        [h('b', null, 'Acceptable'), ' at 112 bits or more, but under 128 or not an AEAD cipher;'],
        [h('b', null, 'Strong'), ' at 128 bits or more in every part, with an AEAD cipher and forward secrecy.'],
      ].map((x) => h('li', null, x))),
      h('p', { class: 'text-2' }, 'An RSA-2048 certificate is 112 bits, so the suites it authenticates read Acceptable. Each suite names its weakest part. The words are this product’s own; the numbers and their sources are in the methodology. Post-quantum readiness is separate: a 128-bit classical algorithm can still be broken by a quantum computer.')),
    sec('baseline', 'The SSH baseline',
      h('p', null, 'An SSH server is judged against a baseline: a named, versioned list of what an SSH server may offer and must offer, every entry cited. It ', h('b', null, 'meets'),
        ' the baseline when nothing it offers should be off and every requirement holds; otherwise the report lists the changes and the ', code('sshd_config'), ' lines that make them. A server whose lists could not be read is not judged; so is one with nothing to change whose RSA host key is offered but could not be read.'),
      ...(bl && bl.baselines ? bl.baselines.map((b) => h('div', { class: 'help-baseline' },
        h('h3', null, b.title, b.id === bl.default ? ' (default)' : '', h('span', { class: 'muted small' }, ` · ${b.id}, version ${b.version}`)),
        h('p', null, h('b', null, 'Requires: '), b.requires.map((r) => r.text).join('; '), '.'),
        h('dl', { class: 'kv' }, Object.keys(KIND_WORDS).filter((k) => b.allowed[k]).flatMap((k) => [
          h('dt', null, KIND_WORDS[k]),
          h('dd', null, b.allowed[k].map((e, i) => [i ? ', ' : '', code(e.name)]))])))) : []),
      h('p', { class: 'text-2' }, 'Every entry’s source and the OpenSSH version that first offers it: ', code('cipherhorizon ssh baselines'), '. The baseline is this product’s own; BSI TR-02102-4 is planned as a second one.')),
    sec('standards', 'Published standards',
      h('p', null, 'Every scan is judged, clause by clause, against the published standards this program carries: for TLS, RFC 9325 (BCP 195), NIST SP 800-52 Rev. 2, BSI TR-02102-2, the ANSSI TLS guide, Mozilla’s Modern and Intermediate profiles, PCI DSS v4.0.1 Requirement 4.2.1 and the CNSA 2.0 profile; for SSH, BSI TR-02102-4 and the CNSA 2.0 SSH profile. The verdicts are on a report’s ', h('b', null, 'Standards'), ' tab, in the endpoint lists, on the Overview, in the PDF and the CSV export, and on the command line.'),
      h('p', null, h('b', null, 'The user story. '), 'An auditor asks “does this endpoint meet PCI DSS?” or a German federal project asks for TR-02102 conformance. The answer is a checklist: each clause of the document, with its section number, whether the endpoint meets it, and what the scan saw. The checklist is the document’s own words paraphrased, never a score; the same facts the findings rest on decide it, so a standard and a finding can never disagree.'),
      h('p', null, h('b', null, 'How a verdict is reached. '), 'A clause is ', h('i', null, 'met'), ', ', h('i', null, 'not met'), ', ', h('i', null, 'not assessed'), ' (the scan holds no evidence either way: a stage did not run, or the document asks for something a network scan cannot see) or ', h('i', null, 'does not apply'), ' (nothing to judge: a CBC rule on a server with no CBC suite). A clause is binding (', code('must'), ': shall, MUST, or a thing the document does not recommend) or a recommendation (', code('should'), '). The endpoint ', h('b', null, 'meets'), ' a standard when no binding clause fails; recommendations not followed are counted beside the verdict. Where a document gives a period of use (BSI’s “use up to” years), the year is applied on the day of evaluation.'),
      ...(sd && sd.standards ? [stdJump(sd.standards), h('div', { class: 'help-stds' }, sd.standards.map((s) => h('details', { class: 'help-std', id: `std-${s.id}` },
        h('summary', null, h('b', null, s.title), ` · ${s.publisher}, ${s.edition} · ${s.protocol.toUpperCase()} · ${s.requirements.length} clauses`),
        h('p', null, s.scope, ' ', h('a', { href: s.url, target: '_blank', rel: 'noopener' }, 'The document')),
        h('table', { class: 'compact' }, h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Clause'), h('th', { scope: 'col' }, 'Level'), h('th', { scope: 'col' }, 'Requirement'))),
          h('tbody', null, s.requirements.map((r) => h('tr', null, h('td', null, code(r.clause)), h('td', null, r.level), h('td', null, r.text))))),
        s.notAssessed && s.notAssessed.length ? h('p', { class: 'text-2' }, h('b', null, 'Not assessed by a network scan: '), s.notAssessed.join('; '), '.') : null)))] : []),
      h('p', { class: 'text-2' }, 'From the command line: ', code('cipherhorizon tls standards'), ' and ', code('ssh standards'), ' list the clauses; a scan prints the verdicts, ', code('--details'), ' every clause, and ', code('--fail-on standard=bcp195'), ' exits 3 when a target does not meet one. The standards are read from the documents themselves and name their edition; when a document changes, the edition changes with it.')),
    sec('clients', 'Client simulation',
      h('p', null, 'A TLS report’s ', h('b', null, 'Clients'), ' tab says what each of two dozen named clients would negotiate with the server: current Chrome, Edge, Firefox and Safari; Android 14, 10, 7 and 4.4; Java 21, 11, 8, 7 and 6; OpenSSL 3.5, 3.0, 1.1.1 and 1.0.2; Go; Windows 11 and 10 Schannel; IE 11 on Windows 7 and IE 8 on Windows XP. For each: the protocol version, the cipher suite, the key-exchange group, whether it gets forward secrecy and post-quantum key exchange; or that it cannot connect, and why (no common version, suite, curve or DH size; a certificate it cannot verify).'),
      h('p', null, h('b', null, 'How it is computed. '), 'Nothing is sent. The scan has already enumerated every version, suite and group the server accepts and found out who decides the order; each client’s profile is its published defaults (the vendor’s source tree or release notes, named on the profile). The simulation takes the highest common version, then the first suite in the deciding side’s order that both support and whose key exchange the client can complete, then the group the server would pick (with a HelloRetryRequest when the client’s first key share does not match). A client that sends no server name is told it gets the default certificate.'),
      h('p', null, h('b', null, 'CA keys browsers and operating systems plan to stop trusting. '), 'Root programs have set dates for ECDSA P-256 CA keys: Windows plans to stop trusting P-256 roots from 23 February 2027; Chrome, Edge and Apple plan to stop trusting any chain with a P-256 CA key, intermediate or root, from 15 March 2027. These are announced plans, and a date can move. The server’s own key is not covered. Chrome, Edge, Safari 26 and the Windows clients apply their own program’s rule: a client marked ',
        h('b', null, 'set to stop connecting'), ' will refuse the site from that day if the plan goes ahead; ', h('b', null, 'may fail'), ' means only one of the chains the server sends is covered, and the server chooses which one a client gets. Firefox is unchanged: Mozilla has set no date. The fix is a certificate from a chain with no P-256 CA key: ideally ECDSA P-384, or RSA 3072 or 4096, as Chrome and Edge recommend. The finding “Browsers and operating systems have set a date to stop trusting a CA key on the chain” names the CA.'),
      h('p', { class: 'text-2' }, 'The profiles are defaults, not a capture of a particular device: an application can enable or disable versions and suites. Where a default depends on an update (Java 8 before 8u261, Android 4.4 apps enabling TLS 1.2), the profile’s note says so. The list and each profile’s source are in docs/clients.md.')),
    sec('limits', 'What is and is not checked',
      h('p', null, 'Every protocol from SSLv2 to TLS 1.3, every cipher suite and key-exchange group, the certificate chain against the bundled root stores, OCSP stapling, CRL revocation, Certificate Transparency, session resumption and early data (0-RTT), weak-key tests on every served key, and session features: about 70 checks, each listed on the endpoint’s page as found, passed, not checked or not applicable. Revocation is shown as status unknown unless a stapled response or, with CRL lookups on, a current CRL from the issuer vouches for the certificate.'),
      h('p', null, h('b', null, 'One HTTP request. '), 'Every check exchanges only TLS handshake messages except one: after the handshake, a plain ', code('GET /'),
        ' is sent to read the ', code('Strict-Transport-Security'), ' header (at most 8 KiB, no body kept, no redirect followed). This server has it ',
        h('b', null, a.httpChecks === false ? 'off' : 'on'), '; ', h('a', { href: '#/settings' }, 'Settings → Scanning'), ' turns it off or on (', code('--http-checks'), ' sets the starting value).'),
      h('p', null, h('b', null, 'CRL lookups (optional). '), 'With CRL lookups on (', h('a', { href: '#/settings' }, 'Settings → Scanning'), '; ', code('--revocation'), ' sets the starting value) a scan also fetches the CRL each certificate on the served chain names, from the CA’s CRL server: plain HTTP only, at most 16 MiB, never from private, loopback or cloud-metadata addresses unless “CRL servers on private addresses” is on in Settings (', code('--revocation-private'), ' sets its starting value). Each certificate is checked against its own issuer’s CRL, up to the root. A revoked certificate is a finding beside the trust verdict, not a reason to stop. This server has them ',
        h('b', null, a.crlLookups ? 'on' : 'off'), '.'),
      h('p', null, h('b', null, 'Not checked:')),
      h('ul', null, [
        'Live OCSP: the CA’s OCSP responder is never contacted (it would tell the CA which site is being checked). CRLs are fetched only with CRL lookups on.',
        'Behavioural vulnerabilities such as Heartbleed or ROBOT: no exploit traffic is sent. Attacks such as POODLE or Sweet32 are inferred from the configuration and labelled as such.',
        'Anything reachable only with a client certificate, or only from another network.',
      ].map((t) => h('li', null, t))),
      h('p', null, 'Private certificate authorities: add your CA to a system (its page → CA bundle) or start the server with ', code('--ca-bundle FILE'), '; endpoints are then judged against it too.')),
    sec('charts', 'Charts and filtered lists',
      h('p', null, 'Every figure that counts something opens it. On the Overview, a readiness level opens the endpoints at that level, a severity opens those findings, and an exposed count opens the exposed endpoints. On Inventory, a ring segment, a bar or a row opens the algorithms, protocol versions, software or certificates it counts. On a report, a point in ',
        h('i', null, 'Readiness over time'), ' opens the scan it stands for.'),
      h('p', null, 'Hover or Tab to a mark to see what it counts; Enter opens it. The list that opens is filtered, and says so: a filter the page has no control for shows as a chip above the list, with × to remove it.'),
      h('p', { class: 'text-2' }, 'The filters are part of the address (for example ', code('#/inventory/certificates?expires=30'), '), so a filtered list can be bookmarked or shared, and Back returns to the chart.')),
    sec('server', 'Running the server',
      h('p', null, 'The server listens on ', code('127.0.0.1:8080'), ' unless told otherwise. Another port:'),
      cmd('cipherhorizon serve --port 9000\ncipherhorizon serve --addr 0.0.0.0 --port 9443 --tls-cert cert.pem --tls-key key.pem --sign-in on'),
      h('p', null, 'Where editing the command is awkward (a container, a service), set ', code('CIPHERHORIZON_PORT'), ' (and ', code('CIPHERHORIZON_ADDR'), ' for the interface); a flag wins over the variable, and ', code('cipherhorizon healthcheck'), ' follows the same variable. ',
        code('--port 0'), ' takes any free port and prints it. If the port is taken, the server says so and suggests the next one.'),
      h('p', { class: 'text-2' }, 'Beyond this machine, the server needs HTTPS (or a TLS-terminating proxy and ', code('--plain-http'), ') and sign-in (or ', code('--open-network'), ').')),
    sec('cli', 'Command line and CI',
      h('p', null, 'The same scanner runs from the command line, with no server:'),
      cmd('cipherhorizon tls scan example.com\ncipherhorizon tls scan smtp://mail.example.com\ncipherhorizon ssh scan bastion.example.com\ncipherhorizon ssh baselines\ncipherhorizon tls scan --json example.com'),
      h('p', null, 'In a pipeline, ', code('--fail-on'), ' exits with code 3 when a target meets a condition, for example losing its post-quantum key exchange:'),
      cmd("cipherhorizon tls scan --fail-on 'level<L3,severity>=high' api.example.com\ncipherhorizon ssh scan --fail-on baseline bastion.example.com"),
      h('p', { class: 'text-2' }, 'Conditions: ', code('level<L3'), ', ', code('score<70'), ' (TLS), ', code('baseline'), ' (SSH), ', code('severity>=high'), ', ', code('finding=PROTO.TLS10'),
        '. Scripts can use this server’s API with an automation token; the API is described at ', h('a', { href: '/api/v1/openapi.json' }, '/api/v1/openapi.json'), '.')),
    sec('assistants', 'Assistants (MCP)',
      h('p', null, 'An assistant that can call tools (Claude Desktop, Claude Code, Cursor, VS Code) can use CipherHorizon through the Model Context Protocol: scan an endpoint and read the verdict, quote the standard clause behind a finding, or look over the fleet.'),
      cmd('claude mcp add cipherhorizon -- cipherhorizon mcp\ncipherhorizon mcp --server https://cipherhorizon.example.net --read-only --scan-allow 10.0.0.0/8\ncipherhorizon serve --mcp'),
      h('p', null, code('cipherhorizon mcp'), ' speaks MCP on stdin and stdout and offers ', code('tls_scan'), ' and ', code('ssh_scan'), ', the same probe and judgement as the scan commands. With ', code('--server'), ' it also offers this server’s fleet: endpoints and their verdicts, stored scans, findings, standards, the inventory. ',
        code('serve --mcp'), ' serves the same at ', code('/mcp'), ' behind this server’s sign-in, each call under the caller’s role.'),
      h('p', { class: 'text-2' }, 'The assistant is an untrusted caller: ', code('--scan-allow'), ' limits what it may scan, ', code('--read-only'), ' leaves it nothing that changes the server, ', code('--no-scan'), ' leaves it the stored results only. The client configurations are in docs/mcp.md.')),
    sec('sources', 'Sources', citations(SOURCES.map(([title, url]) => ({ title, url })))));

  root.appendChild(h('div', { class: 'help-layout' }, toc, body));
  // #/help?topic=strength opens at that topic (links from the report's legends).
  const topic = new URLSearchParams(location.hash.split('?')[1] || '').get('topic');
  // Scroll once now and again when the web fonts are in: their metrics move the sections down.
  if (topic && TOPICS.some(([id]) => id === topic)) {
    const go = () => document.getElementById(`help-${topic}`)?.scrollIntoView({ block: 'start' });
    setTimeout(go, 0);
    if (document.fonts && document.fonts.status !== 'loaded') document.fonts.ready.then(go);
  }
  return null;
}
