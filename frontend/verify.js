// MailStone Verifier — "Verify a proof": drop the files, read the verdict.
//
// The page holds the list of files handed over and shows the report the Go
// engine returns (internal/verify). It decides nothing itself: verdict,
// origin, environment and every sentence come from the report, already in
// the reader's language. Dropping more files verifies again with all of them.

(function () {
    const App = () => window.go.main.App;
    const $ = (id) => document.getElementById(id);

    const drop = $('v-drop');
    const errorBox = $('v-error');
    const busy = $('v-busy');
    const result = $('v-result');
    const stellar = $('v-stellar');

    let paths = [];      // files handed over, in the order they came
    let report = null;   // last report, or null
    let errorCode = '';  // last refusal, to word it again when the language changes
    let errorText = '';
    let run = 0;         // guards against an older verification finishing last

    const baseName = (p) => p.split(/[/\\]/).pop();

    function el(tag, cls, text) {
        const e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text !== undefined && text !== null) e.textContent = text;
        return e;
    }

    function addPaths(list) {
        (list || []).forEach((p) => { if (p && !paths.includes(p)) paths.push(p); });
        if (paths.length) verify();
    }

    async function verify() {
        const mine = ++run;
        errorBox.style.display = 'none';
        busy.style.display = 'flex';
        let res;
        try {
            res = await App().VerifyFiles({ paths, stellar: stellar.checked, lang: currentLang });
        } catch (e) {
            res = { errorCode: 'input', error: String(e && e.message ? e.message : e) };
        }
        if (mine !== run) return;
        busy.style.display = 'none';
        report = res.report || null;
        // A folder was replaced by its files: keep the files, so that each can be removed.
        if (report && report.files) paths = report.files.map((f) => f.path);
        errorCode = report ? '' : (res.errorCode || 'input');
        errorText = res.error || '';
        render();
    }

    function reset() {
        run++;
        paths = [];
        report = null;
        errorCode = '';
        busy.style.display = 'none';
        render();
    }

    // verdictClass: the colour of the verdict. Green is kept for a proof
    // that is conforming, issued by MailStone and from production.
    function verdictClass(r) {
        if (r.verdict === 'non-conforming') return 'bad';
        if (r.verdict === 'nothing') return 'neutral';
        if (r.origin !== 'established') return 'warn';
        return r.environment === 'production' ? 'good' : 'test';
    }

    const ICONS = {
        good: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
        test: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
        warn: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
        bad: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>',
        neutral: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',
    };

    function chip(status, role) {
        if (role === 'proof') return el('span', 'chip chip-ref', t('v.st.ref'));
        return el('span', 'chip chip-' + status, t('v.st.' + status));
    }

    function row(label, value, mono) {
        const r = el('div', 'v-kv');
        r.appendChild(el('span', 'v-k', label));
        r.appendChild(el('span', mono ? 'v-v mono' : 'v-v', value));
        return r;
    }

    function sealText(s) {
        let text = t('v.seal.' + s.state);
        if (s.state !== 'absent') {
            if (s.signer) text += ' — ' + s.signer;
            if (s.signedAt) text += ', ' + s.signedAt;
            if (s.trusted) text += ' — ' + t('v.seal.trusted', { org: s.organisation });
            else if (s.state === 'intact') text += ' — ' + t('v.seal.untrusted');
        }
        return text;
    }

    function renderFiles(r) {
        const box = $('v-files');
        box.textContent = '';
        (r.files || []).forEach((f) => {
            const card = el('div', 'v-file v-file-' + (f.role === 'proof' ? 'ref' : f.status));
            const head = el('div', 'v-file-head');
            head.appendChild(chip(f.status, f.role));
            head.appendChild(el('span', 'v-file-name', f.name));
            head.appendChild(el('span', 'v-file-role', t('v.role.' + f.role)));
            const remove = el('button', 'v-remove', '×');
            remove.title = t('v.remove');
            remove.addEventListener('click', () => {
                paths = paths.filter((p) => p !== f.path);
                if (paths.length) verify(); else reset();
            });
            head.appendChild(remove);
            card.appendChild(head);
            card.appendChild(el('p', 'v-file-detail', f.detail));
            if (f.seal) card.appendChild(row(t('v.seal'), sealText(f.seal)));
            card.appendChild(row('SHA-256', f.sha256, true));
            box.appendChild(card);
        });
        (r.missing || []).forEach((mi) => {
            const card = el('div', 'v-file v-file-missing');
            const head = el('div', 'v-file-head');
            head.appendChild(el('span', 'chip chip-missing', t('v.st.missing')));
            head.appendChild(el('span', 'v-file-name', t('v.role.' + mi.role)));
            card.appendChild(head);
            card.appendChild(el('p', 'v-file-detail', t('v.missingText')));
            card.appendChild(row('SHA-256', mi.sha256, true));
            box.appendChild(card);
        });
        $('v-files-count').textContent = t('v.filesCount', { n: r.verified, m: r.documents });
    }

    // The rows of an export: each certified email, with its attachments
    // and its acknowledgement under it.
    function renderContent(r) {
        const card = $('v-content-card');
        const box = $('v-content');
        box.textContent = '';
        const s = r.export;
        if (!s) { card.style.display = 'none'; return; }
        card.style.display = '';
        $('v-content-count').textContent = t('v.contentCount', { e: s.emails, a: s.attachments, k: s.acknowledgements });
        let block = null;
        (s.entries || []).forEach((e) => {
            const line = el('div', 'v-entry v-entry-' + e.kind);
            line.appendChild(el('span', 'chip chip-' + e.status, t('v.ck.' + e.status)));
            const body = el('div', 'v-check-body');
            let title = e.label || e.id;
            if (e.kind === 'attachment') title = t('v.entry.attachment') + ' — ' + e.label;
            if (e.kind === 'ack') title = t('v.entry.ack');
            body.appendChild(el('div', 'v-check-subject', title));
            if (e.kind === 'email') {
                const who = [];
                if (e.date) who.push(e.date);
                if (e.from) who.push(t('v.entry.from', { v: e.from }));
                if (e.to) who.push(t('v.entry.to', { v: e.to }));
                if (who.length) body.appendChild(el('div', 'v-check-detail', who.join(' — ')));
                body.appendChild(el('div', 'v-check-detail', t('v.entry.id', { v: e.id })));
            } else if (e.size) {
                body.appendChild(el('div', 'v-check-detail', t('v.entry.size', { v: e.size })));
            }
            body.appendChild(el('div', 'v-entry-hash', 'SHA-256 ' + e.fingerprint));
            line.appendChild(body);
            if (e.kind === 'email' || !block) {
                block = el('div', 'v-entry-block');
                box.appendChild(block);
            }
            block.appendChild(line);
        });
    }

    function ledgerText(a) {
        if (a.ledger === 'not-consulted' && a.evidence === 'verified') return t('v.ledger.not-consulted.proven');
        if (a.ledger === 'not-found' && a.evidence === 'verified') return t('v.ledger.not-found.proven');
        const key = 'v.ledger.' + a.ledger;
        return t(key, { n: a.ledgerNumber, at: a.ledgerTime });
    }

    function evidenceText(a) {
        const from = (a.evidenceFrom && a.evidenceFrom !== 'dossier')
            ? t('v.evidence.from.file', { name: a.evidenceFrom }) : t('v.evidence.from.dossier');
        const known = ['verified', 'foreign-account', 'outdated-list', 'failed'];
        const key = 'v.evidence.' + (known.includes(a.evidence) ? a.evidence : 'absent');
        return t(key, { from: from, n: a.ledgerNumber, at: a.ledgerTime, k: (a.validators || []).length, tier: a.topTier, need: a.threshold });
    }

    function authorityText(a) {
        if (a.tokenClass === 'qualified') return t('v.tsa.qualified', { name: a.tokenAuthority });
        if (a.tokenClass === 'recognised') return t('v.tsa.recognised', { unit: a.tokenSigner, name: a.tokenAuthority });
        return t('v.tsa.' + (a.tokenClass === 'internal' ? 'internal' : 'unknown'));
    }

    function renderAnchorings(r) {
        const box = $('v-anchorings');
        box.textContent = '';
        const list = r.anchorings || [];
        $('v-anchorings-count').textContent = '(' + list.length + ')';
        list.forEach((a, i) => {
            const block = el('div', 'v-anchoring');
            block.appendChild(el('div', 'v-anchoring-title', t('v.anchoringN', { i: i + 1, n: list.length })));
            block.appendChild(row(t('v.root'), a.root, true));
            if (a.tokenTime) {
                block.appendChild(row(t('v.token'), t('v.tokenValue', { at: a.tokenTime, signer: a.tokenSigner, serial: a.tokenSerial })));
                block.appendChild(row(t('v.authority'), authorityText(a)));
            }
            block.appendChild(row(t('v.tx'), a.transaction, true));
            block.appendChild(row(t('v.network'), 'Stellar ' + a.network));
            block.appendChild(row(t('v.evidence'), evidenceText(a)));
            if (a.validators && a.validators.length) block.appendChild(row(t('v.validators'), a.validators.join(', ')));
            block.appendChild(row(t('v.ledger'), ledgerText(a)));
            if (a.account) block.appendChild(row(t('v.account'), a.account, true));
            if (a.source) block.appendChild(row(t('v.source'), a.source));
            box.appendChild(block);
        });
    }

    function renderChecks(r) {
        const box = $('v-checks');
        box.textContent = '';
        const list = r.checks || [];
        $('v-checks-count').textContent = '(' + list.length + ')';
        list.forEach((c) => {
            const line = el('div', 'v-check');
            line.appendChild(el('span', 'chip chip-' + c.status, t('v.ck.' + c.status)));
            const body = el('div', 'v-check-body');
            body.appendChild(el('div', 'v-check-subject', c.subject));
            body.appendChild(el('div', 'v-check-detail', c.detail));
            line.appendChild(body);
            box.appendChild(line);
        });
    }

    function renderSteps(r) {
        const box = $('v-steps');
        box.textContent = '';
        const list = r.steps || [];
        $('v-steps-count').textContent = '(' + list.length + ')';
        list.forEach((st) => {
            const block = el('details', 'v-step');
            const sum = el('summary');
            sum.appendChild(el('span', 'chip chip-' + st.status, t('v.ck.' + st.status)));
            sum.appendChild(el('span', 'v-step-title', st.number + '. ' + st.title));
            block.appendChild(sum);
            block.appendChild(el('p', 'v-step-method', st.method));
            (st.values || []).forEach((v) => block.appendChild(row(v.name, v.value, true)));
            if (st.redo && st.redo.length) {
                block.appendChild(el('div', 'v-step-redo-title', t('v.redo')));
                block.appendChild(el('pre', 'v-step-redo', st.redo.join('\n')));
            }
            box.appendChild(block);
        });
    }

    function renderError() {
        errorBox.textContent = '';
        if (!errorCode) { errorBox.style.display = 'none'; return; }
        errorBox.className = 'notice-box' + (errorCode === 'newer-format' ? ' notice-update' : '');
        errorBox.appendChild(el('strong', null, t('v.err.' + errorCode + '.title')));
        errorBox.appendChild(el('p', null, errorCode === 'input' ? errorText : t('v.err.' + errorCode + '.text')));
        if (paths.length) {
            const ul = el('ul');
            paths.forEach((p) => ul.appendChild(el('li', null, baseName(p))));
            errorBox.appendChild(el('p', 'notice-files', t('v.err.files')));
            errorBox.appendChild(ul);
            const again = el('button', 'btn btn-secondary', t('v.reset'));
            again.addEventListener('click', reset);
            errorBox.appendChild(again);
        }
        errorBox.style.display = 'block';
    }

    function render() {
        renderError();
        drop.classList.toggle('compact', !!report);
        if (!report) { result.style.display = 'none'; return; }
        const cls = verdictClass(report);
        $('v-verdict').className = 'verdict verdict-' + cls;
        $('v-icon').innerHTML = ICONS[cls];
        $('v-headline').textContent = report.headline;
        const ul = $('v-explanation');
        ul.textContent = '';
        (report.explanation || []).forEach((e) => ul.appendChild(el('li', null, e)));
        renderFiles(report);
        renderContent(report);
        renderAnchorings(report);
        renderChecks(report);
        renderSteps(report);
        result.style.display = 'block';
    }

    async function save(format) {
        try {
            const path = await App().SaveRecord(format, currentLang);
            if (path) showToast(t('v.saved', { path }));
        } catch (e) {
            showToast(t('error.prefix') + (e && e.message ? e.message : e));
        }
    }

    // Wiring.
    $('v-browse').addEventListener('click', async (e) => {
        e.stopPropagation();
        try { addPaths(await App().SelectFiles()); } catch (err) { /* dialog cancelled */ }
    });
    stellar.addEventListener('change', () => { if (paths.length) verify(); });
    $('v-save-pdf').addEventListener('click', () => save('pdf'));
    $('v-save-json').addEventListener('click', () => save('json'));
    $('v-new').addEventListener('click', (e) => { e.stopPropagation(); reset(); });
    $('v-save-txt').addEventListener('click', () => save('txt'));

    // Files dropped anywhere on the window go to this tab, unless the hash
    // tool is open: it takes the file itself.
    if (window.runtime && window.runtime.OnFileDrop) {
        window.runtime.OnFileDrop((x, y, dropped) => {
            drop.classList.remove('over');
            const hashTab = document.querySelector('.tab-button[data-tab="hash"]');
            if (hashTab && hashTab.classList.contains('active') && dropped && dropped.length) {
                window.takeHashFile(dropped[0]);
                return;
            }
            const tab = document.querySelector('.tab-button[data-tab="verify"]');
            if (tab && !tab.classList.contains('active')) tab.click();
            addPaths(dropped);
        }, false);
    }
    ['dragenter', 'dragover'].forEach((n) => window.addEventListener(n, (e) => { e.preventDefault(); drop.classList.add('over'); }));
    ['dragleave', 'drop'].forEach((n) => window.addEventListener(n, (e) => { e.preventDefault(); drop.classList.remove('over'); }));

    // The report is worded by the engine: ask for it again in the new language.
    document.addEventListener('languagechange', async () => {
        if (report) {
            try { report = (await App().LocalizeReport(currentLang)) || report; } catch (e) { /* keep the current wording */ }
        }
        render();
        renderAnchors();
    });

    // About: the trust anchors of this version.
    let anchors = null;
    async function renderAnchors() {
        const box = $('about-anchors');
        if (!box) return;
        try { anchors = anchors || await App().TrustAnchors(); } catch (e) { return; }
        box.textContent = '';
        (anchors || []).forEach((a) => {
            let label = t('v.anchor.' + a.kind, { name: a.label });
            if (a.environment) label += ' — ' + t('v.env.' + a.environment);
            if (a.validUntil) label += ' (' + t('v.until', { date: a.validUntil }) + ')';
            const item = el('div', 'anchor');
            item.appendChild(el('div', 'anchor-label', label));
            item.appendChild(el('code', 'anchor-value', a.value));
            box.appendChild(item);
        });
    }
    renderAnchors();
})();

// Advanced tools: the four single-value tabs are folded away by default.
(function () {
    const KEY = 'mailstone-verifier-advanced';
    const tabs = document.querySelector('.tabs');
    const toggle = document.getElementById('advanced-toggle');
    let open = false;
    try { open = localStorage.getItem(KEY) === '1'; } catch (e) { /* no storage */ }
    const apply = () => tabs.classList.toggle('advanced-open', open);
    toggle.addEventListener('click', () => {
        open = !open;
        try { localStorage.setItem(KEY, open ? '1' : '0'); } catch (e) { /* ignore */ }
        apply();
        // Folding the tools away while one of them is shown returns to the main screen.
        if (!open && !document.querySelector('.tab-button[data-tab="verify"]').classList.contains('active')) {
            document.querySelector('.tab-button[data-tab="verify"]').click();
        }
    });
    apply();
})();
