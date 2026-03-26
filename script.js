document.addEventListener('DOMContentLoaded', () => {

    /* ──────────────────────────────────────────────────────────────
       CONFIG
    ────────────────────────────────────────────────────────────── */
    const VT_API_KEY = 'be5539822e3864ea93aa8312bfbebf9c0f3b04771a938aa1b729c24a011a74c8';

    // BUG FIX #1: corsproxy.io requires the target URL to be properly
    // URL-encoded in the query string, not raw-appended after "?".
    function proxy(url) {
        return `https://corsproxy.io/?${encodeURIComponent(url)}`;
    }

    // BUG FIX #2: VirusTotal URL IDs use URL-safe base64 (no padding,
    // '+' → '-', '/' → '_').  Plain btoa() breaks on special chars too.
    function vtUrlId(url) {
        // encode UTF-8 safely then base64
        const b64 = btoa(unescape(encodeURIComponent(url)));
        return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    }

    /* ──────────────────────────────────────────────────────────────
       SCANNER CARD – TAB SWITCHING
    ────────────────────────────────────────────────────────────── */
    const scannerCard     = document.querySelector('.scanner-card');
    const mainTabBtns     = scannerCard.querySelectorAll('.tab-btn[data-tab]');
    const tabContents     = scannerCard.querySelectorAll('.tab-content');

    mainTabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            mainTabBtns.forEach(b => b.classList.remove('active'));
            tabContents.forEach(c => c.classList.remove('active'));
            btn.classList.add('active');
            const tabId = btn.getAttribute('data-tab');
            document.getElementById(`tab-${tabId}`)?.classList.add('active');
        });
    });

    /* ──────────────────────────────────────────────────────────────
       RESULTS CARD – TAB SWITCHING (wired once, BUG FIX #3)
       Listening on the parent and delegating keeps this safe even
       when innerHTML of panels changes.
    ────────────────────────────────────────────────────────────── */
    const resultsCard = document.getElementById('results-card');
    const resTabs     = resultsCard.querySelectorAll('.results-tab-btn');
    const resPanels   = resultsCard.querySelectorAll('.result-panel');

    resTabs.forEach(btn => {
        btn.addEventListener('click', () => {
            resTabs.forEach(b  => b.classList.remove('active'));
            resPanels.forEach(p => p.classList.remove('active'));
            btn.classList.add('active');
            const panel = document.getElementById(btn.dataset.panel);
            if (panel) panel.classList.add('active');
        });
    });

    /* ──────────────────────────────────────────────────────────────
       NEW SCAN BUTTON
    ────────────────────────────────────────────────────────────── */
    document.getElementById('new-scan-btn').addEventListener('click', () => {
        resultsCard.style.display = 'none';
        scannerCard.style.display = 'block';
        // clear input fields so the user starts fresh
        document.getElementById('url-input').value    = '';
        document.getElementById('search-input').value = '';
    });

    /* ──────────────────────────────────────────────────────────────
       FILE DROP ZONE
    ────────────────────────────────────────────────────────────── */
    const dropZone  = document.getElementById('drop-zone');
    const fileInput = document.getElementById('file-input');

    dropZone.addEventListener('click', () => fileInput.click());
    dropZone.addEventListener('dragover',  e => { e.preventDefault(); dropZone.classList.add('dragover'); });
    dropZone.addEventListener('dragleave', e => { e.preventDefault(); dropZone.classList.remove('dragover'); });
    dropZone.addEventListener('drop', e => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        if (e.dataTransfer.files.length > 0) handleFile(e.dataTransfer.files[0]);
    });
    fileInput.addEventListener('change', e => {
        if (e.target.files.length > 0) handleFile(e.target.files[0]);
    });

    async function handleFile(file) {
        const h3      = dropZone.querySelector('h3');
        const icon    = dropZone.querySelector('.drop-icon i');
        const origTxt = h3.innerText;
        const origIco = icon.className;

        setDropZoneLoading(h3, icon, `Uploading ${file.name}…`);

        try {
            // 1 ── Upload the file
            const formData = new FormData();
            formData.append('file', file);

            const uploadRes = await fetch(proxy('https://www.virustotal.com/api/v3/files'), {
                method: 'POST',
                headers: { 'x-apikey': VT_API_KEY },
                body: formData
            });

            if (!uploadRes.ok) {
                const errJson = await uploadRes.json().catch(() => ({}));
                throw new Error(errJson?.error?.message || `Upload failed (HTTP ${uploadRes.status})`);
            }
            const uploadJson = await uploadRes.json();
            const analysisId = uploadJson?.data?.id;
            if (!analysisId) throw new Error('VirusTotal did not return an analysis ID.');

            setDropZoneLoading(h3, icon, 'Analyzing… this may take a moment');

            // 2 ── Poll until complete
            const reportJson = await pollAnalysis(analysisId, 20, 4000);
            showFileResults(file.name, reportJson.data.attributes);

        } catch (err) {
            showError(err.message);
        } finally {
            h3.innerText   = origTxt;
            icon.className = origIco;
            dropZone.style.pointerEvents = 'auto';
            fileInput.value = '';
        }
    }

    function setDropZoneLoading(h3, icon, msg) {
        h3.innerText   = msg;
        icon.className = 'fa-solid fa-circle-notch fa-spin';
        dropZone.style.pointerEvents = 'none';
    }

    /* ──────────────────────────────────────────────────────────────
       URL SCAN
    ────────────────────────────────────────────────────────────── */
    document.getElementById('scan-url-btn').addEventListener('click', scanUrl);
    document.getElementById('url-input').addEventListener('keydown', e => {
        if (e.key === 'Enter') scanUrl();
    });

    async function scanUrl() {
        const urlValue = document.getElementById('url-input').value.trim();
        if (!urlValue) { showToast('Please enter a URL to scan.', 'warning'); return; }

        const btn     = document.getElementById('scan-url-btn');
        const origHTML = btn.innerHTML;
        setBtn(btn, 'Scanning…');

        try {
            // BUG FIX #5: Correctly build form-encoded body for VT /urls endpoint
            const submitRes = await fetch(proxy('https://www.virustotal.com/api/v3/urls'), {
                method: 'POST',
                headers: {
                    'x-apikey': VT_API_KEY,
                    'Content-Type': 'application/x-www-form-urlencoded'
                },
                body: `url=${encodeURIComponent(urlValue)}`
            });

            if (!submitRes.ok) {
                const errJson = await submitRes.json().catch(() => ({}));
                throw new Error(errJson?.error?.message || `Submission failed (HTTP ${submitRes.status})`);
            }
            const submitJson = await submitRes.json();
            const analysisId = submitJson?.data?.id;
            if (!analysisId) throw new Error('VirusTotal did not return an analysis ID.');

            // Poll for completion
            const reportJson = await pollAnalysis(analysisId, 12, 3000);

            // Fetch full URL report (details + behavior data)
            // BUG FIX #2 applied here
            const urlId = vtUrlId(urlValue);
            let detailAttr = null;
            try {
                const detailRes = await fetch(proxy(`https://www.virustotal.com/api/v3/urls/${urlId}`), {
                    headers: { 'x-apikey': VT_API_KEY }
                });
                if (detailRes.ok) {
                    const detailJson = await detailRes.json();
                    detailAttr = detailJson?.data?.attributes || null;
                }
            } catch (_) { /* details are optional */ }

            showUrlResults(urlValue, reportJson.data.attributes, detailAttr);

        } catch (err) {
            showError(err.message);
        } finally {
            resetBtn(btn, origHTML);
        }
    }

    /* ──────────────────────────────────────────────────────────────
       SEARCH (domain / IP / hash)
    ────────────────────────────────────────────────────────────── */
    document.getElementById('search-btn').addEventListener('click', searchQuery);
    document.getElementById('search-input').addEventListener('keydown', e => {
        if (e.key === 'Enter') searchQuery();
    });

    async function searchQuery() {
        const query = document.getElementById('search-input').value.trim();
        if (!query) { showToast('Please enter an IP, domain, or file hash.', 'warning'); return; }

        const btn      = document.getElementById('search-btn');
        const origHTML = btn.innerHTML;
        setBtn(btn, 'Searching…');

        try {
            const endpoint = detectSearchEndpoint(query);
            const res  = await fetch(proxy(`https://www.virustotal.com/api/v3/${endpoint}`), {
                headers: { 'x-apikey': VT_API_KEY }
            });

            if (!res.ok) {
                const errJson = await res.json().catch(() => ({}));
                throw new Error(errJson?.error?.message || `Lookup failed (HTTP ${res.status})`);
            }
            const json = await res.json();
            if (json?.error) throw new Error(json.error.message);

            showSearchResults(query, json.data);
        } catch (err) {
            showError(err.message);
        } finally {
            resetBtn(btn, origHTML);
        }
    }

    function detectSearchEndpoint(query) {
        const ipPat     = /^(\d{1,3}\.){3}\d{1,3}$/;
        const md5Pat    = /^[a-fA-F0-9]{32}$/;
        const sha1Pat   = /^[a-fA-F0-9]{40}$/;
        const sha256Pat = /^[a-fA-F0-9]{64}$/;
        const domainPat = /^(?!https?:\/\/)[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$/;

        if (ipPat.test(query))                                      return `ip_addresses/${query}`;
        if (md5Pat.test(query) || sha1Pat.test(query) || sha256Pat.test(query)) return `files/${query}`;
        if (domainPat.test(query))                                  return `domains/${query}`;
        throw new Error('Unrecognized format — enter an IP address, domain name, MD5, SHA-1, or SHA-256 hash.');
    }

    /* ──────────────────────────────────────────────────────────────
       POLLING HELPER
    ────────────────────────────────────────────────────────────── */
    async function pollAnalysis(analysisId, maxAttempts, intervalMs) {
        for (let i = 0; i < maxAttempts; i++) {
            await sleep(intervalMs);
            const pollRes = await fetch(proxy(`https://www.virustotal.com/api/v3/analyses/${analysisId}`), {
                headers: { 'x-apikey': VT_API_KEY }
            });
            if (!pollRes.ok) continue;
            const json = await pollRes.json();
            if (json?.data?.attributes?.status === 'completed') return json;
        }
        throw new Error('Analysis timed out. The scan is still running — please try again in a minute.');
    }

    /* ──────────────────────────────────────────────────────────────
       SHOW RESULTS – URL
    ────────────────────────────────────────────────────────────── */
    function showUrlResults(url, analysis, detailAttr) {
        const stats   = analysis.stats   || {};
        const results = analysis.results || {};

        const { malicious, suspicious, undetected, harmless, total,
                riskScore, statusClass, statusMsg, iconClass, circleColor }
            = calcRisk(stats);

        updateHeader(url, riskScore, total, statusClass, statusMsg, iconClass, circleColor);
        document.getElementById('target-size').textContent = 'Web URL';
        document.getElementById('target-id').textContent   = '';

        renderDetectionTab(results, stats);
        renderDetailsTab(detailAttr, 'url', url, analysis);
        renderBehaviorTab(detailAttr, results, 'url');
        showResultsCard();
    }

    /* ──────────────────────────────────────────────────────────────
       SHOW RESULTS – FILE
    ────────────────────────────────────────────────────────────── */
    function showFileResults(filename, analysis) {
        const stats   = analysis.stats   || {};
        const results = analysis.results || {};
        const meta    = analysis.meta?.file_info || {};

        // File scans: total = number of engine results
        const engineCount = Object.keys(results).length;
        const { malicious, suspicious, statusClass, statusMsg, iconClass, circleColor }
            = calcRisk(stats, engineCount);
        const riskScore = engineCount > 0
            ? Math.round(((stats.malicious || 0) + (stats.suspicious || 0)) / engineCount * 100) : 0;

        updateHeader(filename, riskScore, engineCount, statusClass, statusMsg, iconClass, circleColor);
        document.getElementById('target-size').textContent =
            meta.size ? formatBytes(meta.size) : 'Unknown size';
        document.getElementById('target-id').textContent =
            meta.sha256 ? meta.sha256.substring(0, 16) + '…' : '';

        renderDetectionTab(results, stats);
        renderDetailsTab(null, 'file', filename, analysis);
        renderBehaviorTab(null, results, 'file');
        showResultsCard();
    }

    /* ──────────────────────────────────────────────────────────────
       SHOW RESULTS – SEARCH
    ────────────────────────────────────────────────────────────── */
    function showSearchResults(query, data) {
        const attr    = data?.attributes || {};
        const stats   = attr.last_analysis_stats   || {};
        const results = attr.last_analysis_results || {};

        const { riskScore, total, statusClass, statusMsg, iconClass, circleColor }
            = calcRisk(stats);

        updateHeader(query, riskScore, total, statusClass, statusMsg, iconClass, circleColor);
        document.getElementById('target-size').textContent = data.type || 'Unknown';
        document.getElementById('target-id').textContent   = '';

        renderDetectionTab(results, stats);
        renderDetailsTab(attr, data.type, query, attr);
        renderBehaviorTab(attr, results, data.type);
        showResultsCard();
    }

    /* ──────────────────────────────────────────────────────────────
       RISK CALCULATOR (single source of truth)
    ────────────────────────────────────────────────────────────── */
    function calcRisk(stats, overrideTotal) {
        const malicious  = stats.malicious  || 0;
        const suspicious = stats.suspicious || 0;
        const undetected = stats.undetected || 0;
        const harmless   = stats.harmless   || 0;
        const total      = overrideTotal ?? (malicious + suspicious + undetected + harmless);
        const flagged    = malicious + suspicious;
        const riskScore  = total > 0 ? Math.round((flagged / total) * 100) : 0;

        let statusClass, statusMsg, iconClass, circleColor;
        if (malicious > 0) {
            statusClass = 'status-danger';
            statusMsg   = `${malicious} security vendors flagged this as malicious`;
            iconClass   = 'fa-skull-crossbones';
            circleColor = '#ef4444';
        } else if (suspicious > 0) {
            statusClass = 'status-warning';
            statusMsg   = `${suspicious} security vendors flagged this as suspicious`;
            iconClass   = 'fa-triangle-exclamation';
            circleColor = '#f59e0b';
        } else {
            statusClass = 'status-safe';
            statusMsg   = 'No security vendors flagged this as malicious';
            iconClass   = 'fa-shield-check';
            circleColor = '#10b981';
        }
        return { malicious, suspicious, undetected, harmless, total, flagged, riskScore,
                 statusClass, statusMsg, iconClass, circleColor };
    }

    /* ──────────────────────────────────────────────────────────────
       UPDATE HEADER
    ────────────────────────────────────────────────────────────── */
    function updateHeader(name, riskScore, total, statusClass, statusMsg, iconClass, circleColor) {
        // circle
        const circle    = document.getElementById('score-circle');
        const scoreText = document.getElementById('score-text');
        circle.setAttribute('stroke-dasharray', '0, 100');
        setTimeout(() => {
            circle.setAttribute('stroke-dasharray', `${riskScore}, 100`);
            circle.style.stroke = circleColor;
        }, 60);

        // count-up animation
        scoreText.textContent = '0';
        if (riskScore > 0) {
            let cur = 0;
            const step = Math.max(1, Math.ceil(riskScore / 30));
            const timer = setInterval(() => {
                cur = Math.min(cur + step, riskScore);
                scoreText.textContent = cur;
                if (cur >= riskScore) clearInterval(timer);
            }, 30);
        }

        document.querySelector('.score-label').textContent = 'Risk Score';

        document.getElementById('status-bar').className  = `status-bar ${statusClass}`;
        document.getElementById('status-icon').className = `fa-solid ${iconClass}`;
        document.getElementById('status-text').textContent = statusMsg;
        document.getElementById('target-name').textContent = name;
        document.getElementById('target-date').textContent = new Date().toLocaleTimeString();
    }

    /* ──────────────────────────────────────────────────────────────
       SHOW RESULTS CARD  (BUG FIX #3 – tabs wired once above,
       this function only shows the card + resets to detection tab)
    ────────────────────────────────────────────────────────────── */
    function showResultsCard() {
        scannerCard.style.display  = 'none';
        resultsCard.style.display  = 'block';

        // BUG FIX #4: always reset to the first (Detection) tab
        resTabs.forEach(b  => b.classList.remove('active'));
        resPanels.forEach(p => p.classList.remove('active'));
        resTabs[0]?.classList.add('active');
        resPanels[0]?.classList.add('active');
    }

    /* ──────────────────────────────────────────────────────────────
       DETECTION TAB RENDERER
    ────────────────────────────────────────────────────────────── */
    function renderDetectionTab(results, stats) {
        const container = document.getElementById('detection-content');
        if (!container) return;

        const engines = Object.entries(results || {});
        if (engines.length === 0) {
            container.innerHTML = `<p class="no-data-msg"><i class="fa-solid fa-circle-info"></i> No engine detection data available for this target.</p>`;
            return;
        }

        const mal = stats.malicious  || 0;
        const sus = stats.suspicious || 0;
        const und = stats.undetected || 0;
        const har = stats.harmless   || 0;
        const tot = mal + sus + und + har;

        // Sort: malicious first, then suspicious, then harmless, then undetected
        const order = { malicious: 0, suspicious: 1, harmless: 2, undetected: 3 };
        engines.sort(([, a], [, b]) =>
            (order[a.category] ?? 4) - (order[b.category] ?? 4));

        container.innerHTML = `
            <div class="detection-stats-row">
                <div class="det-stat det-stat-danger">
                    <span class="det-num">${mal}</span><span>Malicious</span>
                </div>
                <div class="det-stat det-stat-warning">
                    <span class="det-num">${sus}</span><span>Suspicious</span>
                </div>
                <div class="det-stat det-stat-safe">
                    <span class="det-num">${har}</span><span>Harmless</span>
                </div>
                <div class="det-stat det-stat-neutral">
                    <span class="det-num">${und}</span><span>Undetected</span>
                </div>
                <div class="det-stat det-stat-total">
                    <span class="det-num">${tot}</span><span>Total Engines</span>
                </div>
            </div>
            <div class="engine-table-wrap">
                <table class="engine-table">
                    <thead>
                        <tr>
                            <th>Security Engine</th>
                            <th>Threat Name / Result</th>
                            <th>Category</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${engines.map(([engine, data]) => {
                            const cat    = data.category || 'undetected';
                            const result = escHtml(data.result || '—');
                            const tdClass = cat === 'malicious' ? 'text-danger'
                                          : cat === 'suspicious' ? 'text-warning'
                                          : 'text-secondary';
                            const badge = cat === 'malicious'  ? `<span class="badge badge-danger">malicious</span>`
                                        : cat === 'suspicious' ? `<span class="badge badge-warning">suspicious</span>`
                                        : cat === 'harmless'   ? `<span class="badge badge-safe">harmless</span>`
                                        :                         `<span class="badge badge-neutral">undetected</span>`;
                            return `<tr>
                                <td class="engine-name">${escHtml(engine)}</td>
                                <td class="${tdClass}">${result}</td>
                                <td>${badge}</td>
                            </tr>`;
                        }).join('')}
                    </tbody>
                </table>
            </div>`;
    }

    /* ──────────────────────────────────────────────────────────────
       DETAILS TAB RENDERER
    ────────────────────────────────────────────────────────────── */
    function renderDetailsTab(attr, type, query, analysis) {
        const container = document.getElementById('details-content');
        if (!container) return;

        const rows = [];

        if (type === 'url') {
            if (attr) {
                push(rows, 'Full URL',                    attr.url);
                push(rows, 'Page Title',                  attr.title);
                push(rows, 'Final URL (after redirects)', attr.final_url);
                push(rows, 'Last Final URL',              attr.last_final_url);
                if (attr.categories && Object.keys(attr.categories).length)
                    push(rows, 'Categories', Object.values(attr.categories).join(', '));
                if (attr.reputation !== undefined && attr.reputation !== null)
                    push(rows, 'Reputation Score', reputationBadge(attr.reputation));
                if (attr.last_analysis_date)
                    push(rows, 'Last Scan Date', new Date(attr.last_analysis_date * 1000).toLocaleString());
                if (attr.total_votes)
                    push(rows, 'Community Votes',
                        `👍 ${attr.total_votes.harmless} Harmless &nbsp;/&nbsp; 💀 ${attr.total_votes.malicious} Malicious`);
                if (attr.html_meta?.description?.length)
                    push(rows, 'Meta Description', attr.html_meta.description.join(' '));
                if (attr.html_meta?.generator?.length)
                    push(rows, 'Generator', attr.html_meta.generator.join(', '));
                if (attr.redirection_chain?.length > 1)
                    push(rows, 'Redirection Chain', attr.redirection_chain.map(escHtml).join(' <span class="arrow">→</span> '));
                if (attr.outgoing_links?.length)
                    push(rows, 'Outgoing Links', attr.outgoing_links.slice(0, 8).map(escHtml).join('<br>'));
            } else {
                push(rows, 'Submitted URL', escHtml(query));
                if (analysis?.date)
                    push(rows, 'Scan Date', new Date(analysis.date * 1000).toLocaleString());
            }
        } else if (type === 'file') {
            const meta = analysis?.meta?.file_info || {};
            push(rows, 'SHA-256',    meta.sha256);
            push(rows, 'SHA-1',      meta.sha1);
            push(rows, 'MD5',        meta.md5);
            push(rows, 'File Size',  meta.size ? formatBytes(meta.size) : null);
            push(rows, 'File Type',  meta.type_description || meta.type_tag);
            if (analysis?.date)
                push(rows, 'Scan Date', new Date(analysis.date * 1000).toLocaleString());
        } else {
            // domain / IP / hash search
            if (attr) {
                push(rows, 'Country',      attr.country);
                push(rows, 'Continent',    attr.continent);
                push(rows, 'ASN',          attr.asn);
                push(rows, 'AS Owner',     attr.as_owner);
                push(rows, 'Network',      attr.network);
                push(rows, 'Registrar',    attr.registrar);
                if (attr.reputation !== undefined && attr.reputation !== null)
                    push(rows, 'Reputation Score', reputationBadge(attr.reputation));
                if (attr.creation_date)
                    push(rows, 'Created', new Date(attr.creation_date * 1000).toLocaleDateString());
                if (attr.last_update_date)
                    push(rows, 'Last Updated', new Date(attr.last_update_date * 1000).toLocaleDateString());
                if (attr.last_analysis_date)
                    push(rows, 'Last Scan Date', new Date(attr.last_analysis_date * 1000).toLocaleString());
                if (attr.tags?.length)
                    push(rows, 'Tags', attr.tags.join(', '));
                if (attr.whois)
                    push(rows, 'WHOIS', `<pre class="whois-pre">${escHtml(attr.whois.substring(0, 600))}…</pre>`);
            }
        }

        if (rows.length === 0) {
            container.innerHTML = `<p class="no-data-msg"><i class="fa-solid fa-circle-info"></i> No additional detail data returned by the API for this target.</p>`;
            return;
        }

        container.innerHTML = `
            <div class="details-table-wrap">
                <table class="details-table">
                    <tbody>
                        ${rows.map(([k, v]) =>
                            `<tr><td class="detail-key">${k}</td><td class="detail-val">${v}</td></tr>`
                        ).join('')}
                    </tbody>
                </table>
            </div>`;
    }

    function push(rows, key, val) {
        if (val !== null && val !== undefined && val !== '') rows.push([key, val]);
    }

    function reputationBadge(rep) {
        const cls = rep < 0 ? 'badge badge-danger' : rep > 0 ? 'badge badge-safe' : 'badge badge-neutral';
        return `<span class="${cls}">${rep}</span>`;
    }

    /* ──────────────────────────────────────────────────────────────
       BEHAVIOR TAB RENDERER
    ────────────────────────────────────────────────────────────── */
    function renderBehaviorTab(attr, results, type) {
        const container = document.getElementById('behavior-content');
        if (!container) return;

        const behaviors = [];

        // URL-specific
        if ((type === 'url') && attr) {
            if (attr.categories && Object.keys(attr.categories).length) {
                behaviors.push({
                    icon: 'fa-tag', color: 'var(--accent)',
                    title: 'URL Category Classification',
                    desc:  `This URL is classified as: <strong>${Object.values(attr.categories).join(', ')}</strong>`
                });
            }
            if (attr.redirection_chain?.length > 1) {
                behaviors.push({
                    icon: 'fa-right-left', color: '#f59e0b',
                    title: `${attr.redirection_chain.length}-Hop Redirect Chain Detected`,
                    desc:  `URL passes through ${attr.redirection_chain.length} redirections: ${attr.redirection_chain.map(escHtml).join(' → ')}`
                });
            }
            if (attr.outgoing_links?.length) {
                behaviors.push({
                    icon: 'fa-arrow-up-right-from-square', color: 'var(--text-secondary)',
                    title: `${attr.outgoing_links.length} Outgoing External Links Found`,
                    desc:  attr.outgoing_links.slice(0, 4).map(escHtml).join(', ')
                                + (attr.outgoing_links.length > 4 ? ` …+${attr.outgoing_links.length - 4} more` : '')
                });
            }
        }

        // Engine-based signals
        const malEng = Object.entries(results || {})
            .filter(([, d]) => d.category === 'malicious').map(([e]) => e);
        if (malEng.length) {
            behaviors.push({
                icon: 'fa-bug', color: 'var(--danger)',
                title: `${malEng.length} Engines Flagged as Malicious`,
                desc:  malEng.slice(0, 8).map(escHtml).join(', ')
                    + (malEng.length > 8 ? ` +${malEng.length - 8} more` : '')
            });
        }

        const susEng = Object.entries(results || {})
            .filter(([, d]) => d.category === 'suspicious').map(([e]) => e);
        if (susEng.length) {
            behaviors.push({
                icon: 'fa-circle-exclamation', color: '#f59e0b',
                title: `${susEng.length} Engines Flagged as Suspicious`,
                desc:  susEng.slice(0, 8).map(escHtml).join(', ')
                    + (susEng.length > 8 ? ` +${susEng.length - 8} more` : '')
            });
        }

        const threatNames = [...new Set(
            Object.values(results || {})
                .filter(d => d.result && d.category !== 'undetected' && d.category !== 'harmless')
                .map(d => d.result)
        )];
        if (threatNames.length) {
            behaviors.push({
                icon: 'fa-skull', color: 'var(--danger)',
                title: `${threatNames.length} Unique Threat Names Identified`,
                desc:  threatNames.slice(0, 12).map(escHtml).join(', ')
                    + (threatNames.length > 12 ? ` …+${threatNames.length - 12} more` : '')
            });
        }

        if (behaviors.length === 0) {
            container.innerHTML = `
                <div class="behavior-safe">
                    <i class="fa-solid fa-shield-check"></i>
                    <h4>No Suspicious Behaviors Detected</h4>
                    <p>This target shows no suspicious behaviors or indicators of compromise based on available engine and network data.</p>
                </div>`;
            return;
        }

        container.innerHTML = `<div class="behavior-list">${
            behaviors.map(b => `
                <div class="behavior-card">
                    <i class="fa-solid ${b.icon}" style="color:${b.color}"></i>
                    <div class="behavior-text">
                        <h4>${b.title}</h4>
                        <p>${b.desc}</p>
                    </div>
                </div>`).join('')
        }</div>`;
    }

    /* ──────────────────────────────────────────────────────────────
       ERROR STATE
    ────────────────────────────────────────────────────────────── */
    function showError(msg) {
        scannerCard.style.display  = 'none';
        resultsCard.style.display  = 'block';

        document.getElementById('status-bar').className  = 'status-bar status-danger';
        document.getElementById('status-icon').className = 'fa-solid fa-circle-xmark';
        document.getElementById('status-text').textContent = `Error: ${msg}`;
        document.getElementById('target-name').textContent  = 'Scan Failed';
        document.getElementById('target-id').textContent    = '';
        document.getElementById('target-size').textContent  = '';
        document.getElementById('target-date').textContent  = '';

        const circle = document.getElementById('score-circle');
        circle.setAttribute('stroke-dasharray', '0, 100');
        circle.style.stroke = '#ef4444';
        document.getElementById('score-text').textContent = '!';

        ['detection-content', 'details-content', 'behavior-content'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = `
                <div class="error-msg">
                    <i class="fa-solid fa-circle-xmark"></i>
                    <div>
                        <strong>Scan Error</strong>
                        <p>${escHtml(msg)}</p>
                        <p class="error-hint">Common causes: CORS proxy blocked the request, invalid API key, or the target was not found. Try opening the browser console (F12) for more detail.</p>
                    </div>
                </div>`;
        });

        showResultsCard();
    }

    /* ──────────────────────────────────────────────────────────────
       TOAST
    ────────────────────────────────────────────────────────────── */
    function showToast(msg, type = 'info') {
        let toast = document.getElementById('vt-toast');
        if (!toast) {
            toast = document.createElement('div');
            toast.id = 'vt-toast';
            document.body.appendChild(toast);
        }
        toast.textContent = msg;
        toast.className   = `toast-notify toast-${type} show`;
        clearTimeout(toast._timer);
        toast._timer = setTimeout(() => toast.classList.remove('show'), 3500);
    }

    /* ──────────────────────────────────────────────────────────────
       BUTTON HELPERS
    ────────────────────────────────────────────────────────────── */
    function setBtn(btn, label) {
        btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> ${label}`;
        btn.disabled  = true;
    }
    function resetBtn(btn, html) {
        btn.innerHTML = html;
        btn.disabled  = false;
    }

    /* ──────────────────────────────────────────────────────────────
       UTILITIES
    ────────────────────────────────────────────────────────────── */
    function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

    function formatBytes(bytes) {
        if (!bytes || bytes === 0) return 'Unknown';
        if (bytes < 1024)    return bytes + ' B';
        if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
        return (bytes / 1048576).toFixed(2) + ' MB';
    }

    // Prevent XSS when injecting API data into innerHTML
    function escHtml(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g,  '&amp;')
            .replace(/</g,  '&lt;')
            .replace(/>/g,  '&gt;')
            .replace(/"/g,  '&quot;')
            .replace(/'/g,  '&#39;');
    }
});
