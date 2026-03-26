/**
 * TraceX — Local Proxy Server
 * ───────────────────────────
 * Serves static files (index.html, style.css, script.js …) and proxies
 * all /api/vt/* requests to the VirusTotal v3 API, injecting the API key
 * server-side so the browser never needs CORS headers.
 *
 * Run:  node server.js
 * Open: http://localhost:3000
 */

const express              = require('express');
const { createProxyMiddleware } = require('http-proxy-middleware');
const path                 = require('path');

const app  = express();
const PORT = 3000;

// ── API key lives only on the server ────────────────────────────────────────
const VT_API_KEY = 'be5539822e3864ea93aa8312bfbebf9c0f3b04771a938aa1b729c24a011a74c8';

// ── Proxy: /api/vt/* ──> https://www.virustotal.com/api/v3/* ───────────────
// IMPORTANT: this must come BEFORE express.static so that /api/vt routes
// are handled by the proxy, not looked up as files on disk.
app.use(
    '/api/vt',
    createProxyMiddleware({
        target: 'https://www.virustotal.com',
        changeOrigin: true,
        // strip "/api/vt" prefix → forward the rest as-is to VT
        pathRewrite: { '^/api/vt': '/api/v3' },
        // inject the API key on every proxied request
        on: {
            proxyReq(proxyReq) {
                proxyReq.setHeader('x-apikey', VT_API_KEY);
            },
            error(err, req, res) {
                console.error('[proxy error]', err.message);
                res.status(502).json({ error: { message: 'Proxy error: ' + err.message } });
            }
        },
        // log each proxied call so you can see what's happening
        logger: console
    })
);

// ── Static files: serve the project folder (HTML, CSS, JS, etc.) ───────────
app.use(express.static(path.join(__dirname)));

// ── Fallback: serve index.html for any unknown route ───────────────────────
app.get('*', (_req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// ── Start ───────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
    console.log('');
    console.log('  ██████████╗ ██████╗  █████╗  ██████╗███████╗██╗  ██╗');
    console.log('     ██╔══╝ ██╔══██╗██╔══██╗██╔════╝██╔════╝╚██╗██╔╝');
    console.log('     ██║    ██████╔╝███████║██║     █████╗   ╚███╔╝ ');
    console.log('     ██║    ██╔══██╗██╔══██║██║     ██╔══╝   ██╔██╗ ');
    console.log('     ██║    ██║  ██║██║  ██║╚██████╗███████╗██╔╝ ██╗');
    console.log('     ╚═╝    ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝╚═╝  ╚═╝');
    console.log('');
    console.log(`  ✅  TraceX server running → http://localhost:${PORT}`);
    console.log(`  🔑  VirusTotal API key injected server-side`);
    console.log(`  🔒  All /api/vt/* requests proxied to virustotal.com`);
    console.log('');
});
