// Simply Hook Executor SPA Client (Vanilla JS, zero dependencies)

class SearchableSelect {
    constructor({ rootId, searchId, valueId, allowFreeText = false, emptyText = 'No matches', onSelect }) {
        this.root = document.getElementById(rootId);
        this.search = document.getElementById(searchId);
        this.valueInput = document.getElementById(valueId);
        this.menu = this.root.querySelector('.combobox-menu');
        this.allowFreeText = allowFreeText;
        this.emptyText = emptyText;
        this.onSelect = onSelect || (() => {});
        this.options = [];

        this.search.addEventListener('input', () => {
            if (!this.allowFreeText) this.valueInput.value = '';
            this.renderMenu(this.search.value);
            this.openMenu();
        });
        this.search.addEventListener('focus', () => {
            this.renderMenu(this.search.value);
            this.openMenu();
        });
        this.search.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                this.closeMenu();
            } else if (e.key === 'Enter') {
                const first = this.menu.querySelector('.combobox-option');
                if (first) {
                    e.preventDefault();
                    first.dispatchEvent(new MouseEvent('mousedown'));
                }
            }
        });
        document.addEventListener('click', (e) => {
            if (!this.root.contains(e.target)) this.closeMenu();
        });
    }

    setOptions(options) {
        this.options = options;
        if (!this.allowFreeText && this.valueInput.value) {
            const current = this.options.find(o => String(o.value) === this.valueInput.value);
            if (current) this.search.value = current.label;
        }
    }

    renderMenu(filterText) {
        const q = (filterText || '').trim().toLowerCase();
        const filtered = this.options.filter(o => o.label.toLowerCase().includes(q));
        if (filtered.length === 0) {
            this.menu.innerHTML = `<div class="combobox-empty">${escapeHtml(this.emptyText)}</div>`;
            return;
        }
        this.menu.innerHTML = filtered.map((o, i) =>
            `<div class="combobox-option" data-index="${i}">${escapeHtml(o.label)}</div>`
        ).join('');
        this.menu.querySelectorAll('.combobox-option').forEach((el, i) => {
            // mousedown fires before input blur so selection registers before menu closes.
            el.addEventListener('mousedown', (e) => {
                e.preventDefault();
                this.select(filtered[i]);
            });
        });
    }

    select(opt) {
        this.search.value = opt.label;
        if (this.valueInput !== this.search) this.valueInput.value = opt.value;
        this.onSelect(opt.value);
        this.closeMenu();
    }

    openMenu() { this.menu.classList.remove('hidden'); }
    closeMenu() { this.menu.classList.add('hidden'); }
}

class PagedCache {
    constructor({ chunkSize = 100, pageSize = 15, fetchChunk }) {
        this.chunkSize = chunkSize;
        this.pageSize = pageSize;
        this.fetchChunk = fetchChunk;
        this.reset();
    }

    reset() {
        this.items = [];
        this.windowStart = 0;
        this.serverOffset = 0;
        this.hasMoreOnServer = true;
        this.currentPage = 1;
        this.prefetching = null;
        this.totalCount = null;
    }

    get totalLocalPages() {
        return Math.max(1, Math.ceil(this.items.length / this.pageSize));
    }

    get totalPages() {
        return this.totalCount !== null ? Math.max(1, Math.ceil(this.totalCount / this.pageSize)) : null;
    }

    get _relativePage() {
        return Math.floor(((this.currentPage - 1) * this.pageSize - this.windowStart) / this.pageSize);
    }

    get currentPageItems() {
        const start = Math.max(0, (this.currentPage - 1) * this.pageSize - this.windowStart);
        return this.items.slice(start, start + this.pageSize);
    }

    get hasNextPage() {
        if (this.totalCount !== null) return this.currentPage * this.pageSize < this.totalCount;
        const nextPageStart = this.currentPage * this.pageSize - this.windowStart;
        return nextPageStart < this.items.length || this.hasMoreOnServer;
    }

    get hasPrevPage() {
        return this.currentPage > 1;
    }

    _normalizeChunk(result) {
        return Array.isArray(result) ? { items: result, totalCount: null } : result;
    }

    async loadFirstChunk() {
        this.reset();
        const { items: chunk, totalCount } = this._normalizeChunk(await this.fetchChunk(0, this.chunkSize));
        this.items = chunk;
        if (totalCount !== null && totalCount !== undefined) this.totalCount = totalCount;
        this.serverOffset = chunk.length;
        this.hasMoreOnServer = chunk.length === this.chunkSize;
        this._maybePrefetch();
    }

    async fetchNextChunk() {
        if (!this.hasMoreOnServer) return;
        if (this.prefetching) return this.prefetching;
        this.prefetching = (async () => {
            const { items: chunk, totalCount } = this._normalizeChunk(
                await this.fetchChunk(this.serverOffset, this.chunkSize)
            );
            this.items = [...this.items, ...chunk];
            if (totalCount !== null && totalCount !== undefined) this.totalCount = totalCount;
            this.serverOffset += chunk.length;
            this.hasMoreOnServer = chunk.length === this.chunkSize;
            this.prefetching = null;
        })();
        return this.prefetching;
    }

    async goToPage(pageNumber) {
        const target = Math.max(1, Math.floor(pageNumber));
        const start = (target - 1) * this.pageSize;
        const relativeStart = start - this.windowStart;

        if (relativeStart >= 0 && relativeStart + this.pageSize <= this.items.length) {
            this.currentPage = target;
            this._maybePrefetch();
            return;
        }
        if (relativeStart >= 0 && relativeStart < this.items.length && this.hasMoreOnServer) {
            await this.fetchNextChunk();
            this.currentPage = target;
            this._maybePrefetch();
            return;
        }

        const { items: page, totalCount } = this._normalizeChunk(await this.fetchChunk(start, this.pageSize));
        this.items = page;
        this.windowStart = start;
        if (totalCount !== null && totalCount !== undefined) this.totalCount = totalCount;
        this.serverOffset = start + page.length;
        this.hasMoreOnServer =
            this.totalCount !== null ? this.serverOffset < this.totalCount : page.length === this.pageSize;
        this.currentPage = target;
    }

    async nextPage() { await this.goToPage(this.currentPage + 1); }

    async prevPage() {
        if (this.currentPage <= 1) return;
        await this.goToPage(this.currentPage - 1);
    }

    async jumpPages(delta) { await this.goToPage(this.currentPage + delta); }

    async setPageSize(size) {
        const next = Math.max(1, Math.floor(size));
        if (next === this.pageSize) return;
        const firstVisibleAbsolute = (this.currentPage - 1) * this.pageSize;
        this.pageSize = next;
        await this.goToPage(Math.floor(firstVisibleAbsolute / next) + 1);
    }

    _maybePrefetch() {
        if (!this.hasMoreOnServer || this.prefetching) return;
        if (this._relativePage === this.totalLocalPages - 2) {
            this.fetchNextChunk().catch(() => {});
        }
    }
}

// Pure-JS HMAC-SHA256 fallback (FIPS 180-4 + RFC 2104) used strictly on plain-HTTP LAN origins
// where Web Crypto (`crypto.subtle`) is unavailable. Verified against RFC 4231 before use.
const PureCrypto = (() => {
    const K = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];
    const H0 = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];
    const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;

    function sha256(bytes) {
        const length = bytes.length;
        const withPadding = new Uint8Array((((length + 8) >> 6) + 1) << 6);
        withPadding.set(bytes);
        withPadding[length] = 0x80;

        const bitLength = length * 8;
        const view = new DataView(withPadding.buffer);
        view.setUint32(withPadding.length - 8, Math.floor(bitLength / 0x100000000), false);
        view.setUint32(withPadding.length - 4, bitLength >>> 0, false);

        const h = H0.slice();
        const w = new Uint32Array(64);
        for (let offset = 0; offset < withPadding.length; offset += 64) {
            for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false);
            for (let i = 16; i < 64; i++) {
                const s0 = (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
                const s1 = (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
            }
            let [a, b, c, d, e, f, g, hh] = h;
            for (let i = 0; i < 64; i++) {
                const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
                const ch = ((e & f) ^ (~e & g)) >>> 0;
                const temp1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
                const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
                const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
                const temp2 = (S0 + maj) >>> 0;
                hh = g; g = f; f = e; e = (d + temp1) >>> 0;
                d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
            }
            h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
            h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
        }
        const out = new Uint8Array(32);
        const outView = new DataView(out.buffer);
        h.forEach((word, i) => outView.setUint32(i * 4, word, false));
        return out;
    }

    function hmacSha256(keyBytes, messageBytes) {
        const BLOCK = 64;
        let key = keyBytes;
        if (key.length > BLOCK) key = sha256(key);
        const padded = new Uint8Array(BLOCK);
        padded.set(key);
        const inner = new Uint8Array(BLOCK + messageBytes.length);
        const outer = new Uint8Array(BLOCK + 32);
        for (let i = 0; i < BLOCK; i++) {
            inner[i] = padded[i] ^ 0x36;
            outer[i] = padded[i] ^ 0x5c;
        }
        inner.set(messageBytes, BLOCK);
        outer.set(sha256(inner), BLOCK);
        return sha256(outer);
    }

    const toHex = bytes => [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');

    function selfTest() {
        const enc = new TextEncoder();
        const digest = toHex(hmacSha256(enc.encode('Jefe'), enc.encode('what do ya want for nothing?')));
        return digest === '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843';
    }

    return { sha256, hmacSha256, toHex, selfTest };
})();

const SigningBackend = {
    get usesWebCrypto() {
        return typeof crypto !== 'undefined' && typeof crypto.subtle !== 'undefined';
    },
    get available() {
        if (this._available === undefined) {
            this._available = this.usesWebCrypto || PureCrypto.selfTest();
        }
        return this._available;
    },
    get reason() {
        return (
            'This dashboard signs every request with HMAC-SHA256, and neither the Web Crypto API ' +
            'nor the built-in fallback is usable in this browser. Serving over HTTPS or localhost ' +
            'restores Web Crypto.'
        );
    }
};

// Signs requests per src/middleware.rs CANONICAL_V1: METHOD\nPATH_AND_QUERY\nTIMESTAMP\nRAW_BODY.
// Tracks per-request-key timestamps in a Map so concurrent/interleaved requests never collide on ReplayGuard.
class RequestSigner {
    constructor(signingSecret) {
        this.signingSecret = signingSecret || '';
        this.cryptoKey = null;
        this._sigTimestamps = new Map();
        this._clockOffsetSec = 0;
    }

    syncClock(serverEpochSec) {
        if (Number.isFinite(serverEpochSec)) {
            this._clockOffsetSec = serverEpochSec - Math.floor(Date.now() / 1000);
        }
    }

    async key() {
        if (!this.cryptoKey) {
            this.cryptoKey = await crypto.subtle.importKey(
                'raw',
                new TextEncoder().encode(this.signingSecret),
                { name: 'HMAC', hash: 'SHA-256' },
                false,
                ['sign']
            );
        }
        return this.cryptoKey;
    }

    async digest(message) {
        const encoder = new TextEncoder();
        const messageBytes = encoder.encode(message);
        if (SigningBackend.usesWebCrypto) {
            const signature = await crypto.subtle.sign('HMAC', await this.key(), messageBytes);
            return PureCrypto.toHex(new Uint8Array(signature));
        }
        return PureCrypto.toHex(
            PureCrypto.hmacSha256(encoder.encode(this.signingSecret), messageBytes)
        );
    }

    async headers(method, pathAndQuery, body) {
        const sigKey = `${method.toUpperCase()}\n${pathAndQuery}\n${body ?? ''}`;
        const wallSec = Math.floor(Date.now() / 1000) + this._clockOffsetSec;
        const prevSec = this._sigTimestamps.get(sigKey);
        const nowSec = prevSec !== undefined && wallSec <= prevSec ? prevSec + 1 : wallSec;
        this._sigTimestamps.set(sigKey, nowSec);
        if (this._sigTimestamps.size > 256) {
            const cutoff = wallSec - 600;
            for (const [k, ts] of this._sigTimestamps) {
                if (ts < cutoff) this._sigTimestamps.delete(k);
            }
        }

        const timestamp = nowSec.toString();
        const canonical = `${method.toUpperCase()}\n${pathAndQuery}\n${timestamp}\n${body ?? ''}`;
        return {
            'X-Timestamp': timestamp,
            'X-Signature-256': `sha256=${await this.digest(canonical)}`
        };
    }
}

class HookExecutorClient {
    static AUTH_MODE_HINTS = {
        CANONICAL_V1:
            '<strong>Keyless:</strong> refused (401). <strong>Keyed:</strong> a permitted key\'s ' +
            'signature is verified against the template below (or the service default). ' +
            '<em>A valid key with can_execute always works here regardless.</em>',
        API_KEY_ONLY:
            '<strong>Keyless:</strong> refused (401). Legacy mode; <em>a valid key with can_execute always works here regardless.</em>',
        HMAC_ONLY:
            '<strong>Keyless:</strong> accepted with a valid HMAC-SHA256 signature over the raw body alone ' +
            '(no timestamp, <strong>no anti-replay protection</strong>). <em>A valid key with can_execute bypasses this requirement.</em>',
        NONE:
            '<strong>Keyless:</strong> accepted without auth when REQUIRE_SIGNED_REQUESTS is false. ' +
            '<em>A valid key with can_execute still works here too.</em>'
    };

    constructor() {
        this.apiKey = localStorage.getItem('simply_hook_executor_key') || '';
        this.signer = new RequestSigner(localStorage.getItem('simply_hook_executor_signing_secret') || '');

        // requestBase: browser-relative path; signingBase: server-seen prefix behind reverse proxy.
        this.requestBase = HookExecutorClient.deriveRequestBase();
        this.signingBase = HookExecutorClient.normalizeBasePath(
            localStorage.getItem('simply_hook_executor_api_base') || ''
        );
        this.state = {
            profile: null,
            hooks: [],
            apiKeys: [],
            settings: null,
            sshCredentials: [],
            sshTargets: [],
            selectedExecutionIds: new Set(),
            selectedHookIds: new Set(),
            selectedKeyIds: new Set(),
            pendingKeyResolution: null
        };
        this._loginInFlight = false;
        this._auditPaginationBusy = false;

        this.execCache = new PagedCache({ fetchChunk: (offset, limit) => this.fetchExecutionsChunk(offset, limit) });
        this.auditCache = new PagedCache({ fetchChunk: (offset, limit) => this.fetchAuditLogsChunk(offset, limit) });

        this.execHookFilterCombobox = new SearchableSelect({
            rootId: 'exec-hook-filter-combobox',
            searchId: 'exec-hook-filter',
            valueId: 'exec-hook-filter',
            allowFreeText: true,
            emptyText: 'No matching hooks',
            onSelect: () => this.loadExecutions()
        });
        this.rightsHookCombobox = new SearchableSelect({
            rootId: 'manage-rights-hook-combobox',
            searchId: 'manage-rights-hook-search',
            valueId: 'manage-rights-hook',
            emptyText: 'No matching hooks'
        });

        this.init();
    }

    async init() {
        this.bindEvents();

        if (window.location.protocol === 'file:') {
            this.showLogin();
            this.showLoginError(
                "This dashboard must be opened through the daemon's own web server (http:// or " +
                'https://), not as a local file.'
            );
            document.getElementById('login-form').querySelectorAll('input, button')
                .forEach(el => { el.disabled = true; });
            return;
        }

        if (!SigningBackend.available) {
            this.showLogin();
            this.showLoginError(SigningBackend.reason);
            document.getElementById('login-form').querySelectorAll('input, button')
                .forEach(el => { el.disabled = true; });
            return;
        }

        if (this.apiKey && this.signer.signingSecret) {
            await this.verifyAuth();
        } else if (this.apiKey) {
            this.handleAuthFailure();
        } else {
            this.showLogin();
        }
    }

    static normalizeBasePath(raw) {
        const trimmed = (raw || '').trim();
        if (!trimmed) return '/api';
        return `/${trimmed.replace(/^\/+/, '').replace(/\/+$/, '')}`;
    }

    static deriveRequestBase() {
        const path = window.location.pathname;
        const dir = path.slice(0, path.lastIndexOf('/') + 1) || '/';
        return `${dir}api`.replace(/\/{2,}/g, '/');
    }

    static deriveWebhookUrl(webhookPath) {
        const path = window.location.pathname;
        const dir = path.slice(0, path.lastIndexOf('/') + 1) || '/';
        const fullPath = `${dir}${webhookPath.replace(/^\//, '')}`.replace(/\/{2,}/g, '/');
        return `${window.location.origin}${fullPath}`;
    }

    setApiBaseOverride(raw) {
        const normalized = HookExecutorClient.normalizeBasePath(raw);
        this.signingBase = normalized;
        if (normalized === '/api') {
            localStorage.removeItem('simply_hook_executor_api_base');
        } else {
            localStorage.setItem('simply_hook_executor_api_base', normalized);
        }
    }

    // ───────────────────────────────────────────────────────
    // Fetch Wrapper (Signed CANONICAL_V1 + Replay/Clock Recovery)
    // ───────────────────────────────────────────────────────
    async apiFetch(endpoint, options = {}, isRetry = false) {
        const method = (options.method || 'GET').toUpperCase();
        const requestPath = `${this.requestBase}${endpoint}`;
        const signedPath = `${this.signingBase}${endpoint}`;
        const body = options.body ?? '';

        try {
            const headers = {
                'Content-Type': 'application/json',
                ...(options.headers || {}),
                'X-API-Key': this.apiKey,
                ...(await this.signer.headers(method, signedPath, body))
            };

            const res = await fetch(requestPath, { ...options, headers });

            const text = await res.text();
            let data = {};
            if (text && text.trim().length > 0) {
                try {
                    data = JSON.parse(text);
                } catch {
                    data = text;
                }
            }

            if (res.status === 401) {
                const message = (data && typeof data === 'object' ? data.error : null) || '';
                const isReplay = message.includes('already been used') || message.includes('already used');
                const isTimestamp = message.includes('timestamp');

                if (!isRetry && isTimestamp) {
                    const serverDate = res.headers.get('date');
                    const parsedServerMs = serverDate ? Date.parse(serverDate) : NaN;
                    if (!Number.isNaN(parsedServerMs)) {
                        this.signer.syncClock(Math.floor(parsedServerMs / 1000));
                    } else {
                        await new Promise(r => setTimeout(r, 1100));
                    }
                    return this.apiFetch(endpoint, options, true);
                }
                if (!isRetry && isReplay) {
                    await new Promise(r => setTimeout(r, 1100));
                    return this.apiFetch(endpoint, options, true);
                }
                if (isReplay) {
                    throw new Error('Duplicate request detected — please try again.');
                }
                if (isTimestamp) {
                    throw new Error(message);
                }
                this.handleAuthFailure();
                throw new Error('Session expired or invalid API key — please log in again.');
            }

            if (!res.ok) {
                const errMsg = (data && typeof data === 'object' ? data.error : null)
                    || (typeof data === 'string' ? data : null)
                    || `HTTP ${res.status}`;
                const err = new Error(errMsg);
                err.status = res.status;
                err.data = data;
                throw err;
            }

            return options.withHeaders ? { data, headers: res.headers } : data;
        } catch (error) {
            if (!options.suppressErrorToast) {
                this.showToast(error.message || 'Request failed', 'error');
            }
            throw error;
        }
    }

    // ───────────────────────────────────────────────────────
    // Auth Flow
    // ───────────────────────────────────────────────────────
    handleAuthFailure() {
        this.apiKey = '';
        this.signer = new RequestSigner('');
        this.state.profile = null;
        localStorage.removeItem('simply_hook_executor_key');
        localStorage.removeItem('simply_hook_executor_signing_secret');
        this.showLogin();
    }

    async verifyAuth({ persistCredentials = null } = {}) {
        try {
            this.state.profile = await this.apiFetch('/auth/me');
            if (persistCredentials) {
                localStorage.setItem('simply_hook_executor_key', persistCredentials.key);
                localStorage.setItem('simply_hook_executor_signing_secret', persistCredentials.signingSecret);
            }
            this.showDashboard();
            this.enforceRBACUI();
            this.loadInitialData();
            return true;
        } catch {
            if (persistCredentials) {
                this.apiKey = '';
                this.signer = new RequestSigner('');
            }
            this.showLogin();
            return false;
        }
    }

    async login(key, signingSecret) {
        if (this._loginInFlight) return;
        if (!key || !signingSecret) {
            this.showLoginError('An API key and its signing secret are both required.');
            return;
        }

        const btn = document.getElementById('login-submit-btn');
        this._loginInFlight = true;
        if (btn) {
            btn.disabled = true;
            btn.textContent = 'Unlocking...';
        }
        try {
            this.apiKey = key;
            this.signer = new RequestSigner(signingSecret);
            this.hideLoginError();
            await this.verifyAuth({ persistCredentials: { key, signingSecret } });
        } finally {
            this._loginInFlight = false;
            if (btn) {
                btn.disabled = false;
                btn.textContent = 'Unlock Dashboard';
            }
        }
    }

    showLoginError(message) {
        const box = document.getElementById('login-error');
        box.textContent = message;
        box.classList.remove('hidden');
    }

    hideLoginError() {
        const box = document.getElementById('login-error');
        box.textContent = '';
        box.classList.add('hidden');
    }

    logout() {
        this.handleAuthFailure();
        const keyInput = document.getElementById('login-key');
        const secretInput = document.getElementById('login-signing-secret');
        if (keyInput) keyInput.value = '';
        if (secretInput) secretInput.value = '';
        this.hideLoginError();
        this.showToast('Logged out successfully', 'success');
    }

    activateTab(tabBtn) {
        if (!tabBtn) return;
        document.querySelectorAll('.tab-btn').forEach(b => {
            b.classList.remove('active');
            b.setAttribute('aria-selected', 'false');
        });
        document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
        tabBtn.classList.add('active');
        tabBtn.setAttribute('aria-selected', 'true');
        document.getElementById(`tab-${tabBtn.dataset.tab}`)?.classList.add('active');
    }

    enforceRBACUI() {
        const p = this.state.profile;
        if (!p) return;
        const canManageAnyHook = p.is_master
            || p.can_manage_hooks
            || (p.hook_permissions || []).some(h => h.can_manage)
            || (this.state.hooks || []).some(h => h.is_owner);

        const tier = p.is_master ? 'master' : (p.can_manage_keys ? 'parent' : 'daughter');
        const banner = document.getElementById('current-key-tier');
        if (banner) {
            banner.className = `identity-pill identity-pill-${tier}`;
            const dot = document.createElement('span');
            dot.className = 'identity-pill-dot';
            const tierLabel = document.createElement('span');
            tierLabel.textContent = tier.toUpperCase();
            const children = [dot, tierLabel];
            if (p.name) {
                const nameEl = document.createElement('span');
                nameEl.className = 'identity-pill-name';
                nameEl.textContent = p.name;
                children.push(nameEl);
            }
            banner.replaceChildren(...children);
            banner.title = {
                master: 'The Master key: full access, unique, and pinned at startup.',
                parent: 'A Parent key: may create Daughter keys, but cannot grant global scopes (R4).',
                daughter: 'A Daughter key: no key management, no resource creation.'
            }[tier];
        }

        const setVisible = (id, visible) => {
            document.getElementById(id)?.classList.toggle('hidden', !visible);
        };
        setVisible('btn-open-create-key', p.is_master || p.can_manage_keys);
        setVisible('btn-open-manage-rights', p.is_master || p.can_manage_keys);
        setVisible('btn-open-create-ssh-credential', p.is_master || p.can_manage_ssh);
        setVisible('btn-open-create-ssh-target', p.is_master || p.can_manage_ssh);
        setVisible('hooks-tab-btn', canManageAnyHook);
        setVisible('btn-open-create-hook-modal', p.is_master || p.can_manage_hooks);
        setVisible('keys-tab-btn', p.is_master || p.can_manage_keys);
        // Settings and Audit Logs are strictly Master-only; SSH Infrastructure requires Master or can_manage_ssh.
        setVisible('settings-tab-btn', p.is_master);
        setVisible('audit-tab-btn', p.is_master);
        setVisible('ssh-tab-btn', p.is_master || p.can_manage_ssh);

        // If the currently active tab is hidden for this role, switch to the first visible tab.
        const activeTab = document.querySelector('.tab-btn.active');
        if (!activeTab || activeTab.classList.contains('hidden')) {
            const firstVisible = [...document.querySelectorAll('.tab-btn')]
                .find(b => !b.classList.contains('hidden'));
            if (firstVisible) this.activateTab(firstVisible);
        }

        const showDeleted = document.getElementById('hooks-show-deleted');
        if (showDeleted) {
            showDeleted.disabled = !p.is_master;
            showDeleted.title = p.is_master ? '' : 'Only master API keys can view the hook trash';
            if (!p.is_master && showDeleted.checked) {
                showDeleted.checked = false;
                this.loadHooks();
            }
        }

        this.applyRunAsUserGuard();
        this.applyGlobalScopeGuard();
        this.applyKeylessHooksGuard();
    }

    applyGlobalScopeGuard() {
        const isMaster = Boolean(this.state.profile?.is_master);
        const createGrid = document.getElementById('apikey-master-only-scopes');
        const createNote = document.getElementById('apikey-scopes-locked-note');
        if (createGrid && createNote) {
            createGrid.classList.toggle('hidden', !isMaster);
            createNote.classList.toggle('hidden', isMaster);
            if (!isMaster) {
                ['apikey-can-manage-keys', 'apikey-can-manage-hooks', 'apikey-can-manage-ssh'].forEach(id => {
                    const cb = document.getElementById(id);
                    if (cb) cb.checked = false;
                });
            }
        }

        ['edit-key-can-manage-keys', 'edit-key-can-manage-hooks', 'edit-key-can-manage-ssh'].forEach(id => {
            const input = document.getElementById(id);
            if (input) {
                input.disabled = !isMaster;
                input.title = isMaster ? '' : 'Only the Master key may change this scope (R4)';
            }
        });
    }

    syncApiKeySigningFields() {
        const wantsManageKeys = document.getElementById('apikey-can-manage-keys').checked;
        const secretCheckbox = document.getElementById('apikey-generate-signing-secret');
        if (wantsManageKeys) {
            secretCheckbox.checked = true;
            secretCheckbox.disabled = true;
            secretCheckbox.title = 'can_manage_keys requires a signing secret';
        } else {
            secretCheckbox.disabled = false;
            secretCheckbox.title = '';
        }
        document.getElementById('apikey-canonical-template-group').classList.toggle('hidden', !secretCheckbox.checked);
    }

    applyRunAsUserGuard() {
        const isMaster = Boolean(this.state.profile?.is_master);
        const input = document.getElementById('edit-hook-run-as-user');
        if (!input) return;
        input.disabled = !isMaster;
        input.placeholder = isMaster ? 'leave empty to run as the daemon user' : 'master keys only';
        input.title = isMaster ? '' : 'Only master API keys can assign run_as_user privileges';
        const hint = input.nextElementSibling;
        if (hint && hint.classList.contains('text-muted')) {
            hint.textContent = isMaster
                ? 'Runs the script via sudo -n -u <user> --. Requires a matching NOPASSWD rule in sudoers.'
                : 'Only master API keys can assign run_as_user privileges.';
        }
    }

    syncHookAuthFields(prefix) {
        const modeSelect = document.getElementById(`${prefix}-auth-mode`);
        if (!modeSelect) return;
        const mode = modeSelect.value;
        const needsSecret = mode === 'HMAC_ONLY';
        const needsTemplate = mode === 'CANONICAL_V1';

        const toggle = (id, visible) => {
            document.getElementById(id)?.classList.toggle('hidden', !visible);
        };
        toggle(`${prefix}-hmac-secret-group`, needsSecret);
        toggle(`${prefix}-hmac-transport-group`, needsSecret);
        toggle(`${prefix}-canonical-template-group`, needsTemplate);

        const secretInput = document.getElementById(`${prefix}-hmac-secret`);
        const isCreate = document.getElementById('edit-hook-id')?.value === '';
        if (secretInput) secretInput.required = needsSecret && isCreate;

        const hint = document.getElementById(`${prefix}-auth-mode-hint`);
        if (hint) hint.innerHTML = HookExecutorClient.AUTH_MODE_HINTS[mode] || '';
    }

    applyKeylessHooksGuard() {
        const allowed = this.state.profile?.keyless_hooks_allowed !== false;
        document.querySelectorAll('#edit-hook-auth-mode option[value="NONE"]').forEach(opt => {
            opt.disabled = !allowed;
            opt.title = allowed
                ? ''
                : 'This deployment requires signed requests (REQUIRE_SIGNED_REQUESTS) — a NONE hook is unreachable keylessly';
        });
    }

    applyLegacyAuthModeOption(currentMode) {
        const select = document.getElementById('edit-hook-auth-mode');
        const existing = select.querySelector('option[value="API_KEY_ONLY"]');
        if (existing) existing.remove();
        if (currentMode === 'API_KEY_ONLY') {
            const opt = document.createElement('option');
            opt.value = 'API_KEY_ONLY';
            opt.textContent = 'Bearer only (API_KEY_ONLY) — legacy, choose another mode to migrate off it';
            select.insertBefore(opt, select.firstChild);
        }
    }

    syncHookExecutionFields() {
        const modeSelect = document.getElementById('edit-hook-execution-type');
        if (!modeSelect) return;
        const isSsh = modeSelect.value === 'SSH';
        document.getElementById('edit-hook-ssh-target-group')?.classList.toggle('hidden', !isSsh);
        const targetSelect = document.getElementById('edit-hook-ssh-target');
        if (targetSelect) targetSelect.required = isSsh;

        const hint = document.getElementById('edit-hook-script-path-hint');
        if (hint) {
            hint.textContent = isSsh
                ? "Command to run on the remote host (validated as non-empty and not shaped like NAME=VALUE)."
                : 'Absolute path to a single executable — never a shell command line.';
        }
    }

    populateHookSshTargetSelect(selectedId) {
        const select = document.getElementById('edit-hook-ssh-target');
        if (!select) return;
        const targets = this.state.sshTargets || [];
        select.innerHTML = '<option value="">-- Select SSH Target --</option>' +
            targets.map(t => `<option value="${escapeHtml(t.id)}">${escapeHtml(t.name)} (${escapeHtml(t.host)}:${t.port})</option>`).join('');
        select.value = (selectedId && targets.some(t => t.id === selectedId)) ? selectedId : '';
    }

    // ───────────────────────────────────────────────────────
    // Data Loading
    // ───────────────────────────────────────────────────────
    async loadInitialData() {
        const p = this.state.profile;
        const tasks = [this.loadHooks(), this.loadExecutions()];
        if (p?.is_master || p?.can_manage_keys) tasks.push(this.loadKeys());
        if (p?.is_master || p?.can_manage_ssh) {
            tasks.push(this.loadSshCredentials());
            tasks.push(this.loadSshTargets());
        }
        if (p?.is_master) {
            tasks.push(this.loadSettings());
            tasks.push(this.loadAuditLogs());
        }
        await Promise.allSettled(tasks);
    }

    async loadHooks() {
        try {
            this.state.selectedHookIds.clear();
            const showDeleted = Boolean(document.getElementById('hooks-show-deleted')?.checked);
            const params = showDeleted ? '?include_deleted=true' : '';
            this.state.hooks = await this.apiFetch(`/hooks${params}`);
            this.renderHooksTable();
            if (this.state.profile) this.enforceRBACUI();

            const live = this.state.hooks.filter(h => !h.is_deleted);
            this.execHookFilterCombobox.setOptions(live.map(h => ({ value: h.name, label: h.name })));
            this.rightsHookCombobox.setOptions(live.map(h => ({ value: h.id, label: h.name })));
        } catch {}
    }

    buildExecutionFilterParams() {
        const params = new URLSearchParams();
        const hookQ = document.getElementById('exec-hook-filter').value;
        const keyQ = document.getElementById('exec-key-filter').value.trim();
        const since = HookExecutorClient.toRfc3339(document.getElementById('exec-since-filter').value);
        const until = HookExecutorClient.toRfc3339(document.getElementById('exec-until-filter').value);
        if (hookQ) params.append('hook', hookQ);
        if (keyQ) params.append('api_key', keyQ);
        if (since) params.append('since', since);
        if (until) params.append('until', until);
        return params;
    }

    async fetchExecutionsChunk(offset, limit) {
        const statusQ = document.getElementById('exec-status-filter').value;
        const params = this.buildExecutionFilterParams();
        params.set('limit', limit);
        params.set('offset', offset);
        if (statusQ) params.set('status', statusQ);

        const { data, headers } = await this.apiFetch(`/executions?${params.toString()}`, { withHeaders: true });
        const totalCount = parseInt(headers.get('x-total-count'), 10);
        return { items: data, totalCount: Number.isNaN(totalCount) ? null : totalCount };
    }

    async fetchExecutionStatusCount(status) {
        const params = this.buildExecutionFilterParams();
        params.set('limit', 1);
        params.set('offset', 0);
        if (status) params.set('status', status);
        const { headers } = await this.apiFetch(`/executions?${params.toString()}`, { withHeaders: true });
        const count = parseInt(headers.get('x-total-count'), 10);
        return Number.isNaN(count) ? 0 : count;
    }

    clearExecutionFilters() {
        ['exec-hook-filter', 'exec-key-filter', 'exec-since-filter', 'exec-until-filter', 'exec-status-filter']
            .forEach(id => { document.getElementById(id).value = ''; });
        this.loadExecutions();
    }

    async loadExecutions() {
        try {
            this.state.selectedExecutionIds.clear();
            await this.execCache.loadFirstChunk();
            this.renderExecutionsTable();
            await this.renderStats();
            this.updateExecPaginationUI();
        } catch {}
    }

    async loadKeys() {
        try {
            this.state.selectedKeyIds.clear();
            this.state.apiKeys = await this.apiFetch('/keys');
            this.renderKeysTable();
            this.updateRightsSelector();
        } catch {}
    }

    async loadSettings() {
        try {
            this.state.settings = await this.apiFetch('/settings');
            this.renderSettings();
        } catch {}
    }

    // Readable by Master or keys granted `can_manage_ssh` (non-Master callers see only their own credentials).
    async loadSshCredentials() {
        try {
            this.state.sshCredentials = await this.apiFetch('/ssh-credentials');
            this.renderSshCredentialsTable();
            this.populateSshCredentialSelects();
        } catch {}
    }

    // Readable by Master, `can_manage_ssh`, or `can_manage_hooks` (for the hook config modal's target dropdown).
    async loadSshTargets() {
        try {
            this.state.sshTargets = await this.apiFetch('/ssh-targets');
            this.renderSshTargetsTable();
            return true;
        } catch {
            this.state.sshTargets = [];
            return false;
        }
    }

    static toRfc3339(datetimeLocalValue) {
        if (!datetimeLocalValue) return '';
        const d = new Date(datetimeLocalValue);
        return Number.isNaN(d.getTime()) ? '' : d.toISOString();
    }

    async fetchAuditLogsChunk(offset, limit) {
        const params = new URLSearchParams({ limit, offset });
        const action = document.getElementById('audit-action-filter').value.trim();
        const ip = document.getElementById('audit-ip-filter').value.trim();
        const apiKey = document.getElementById('audit-key-filter').value.trim();
        const since = HookExecutorClient.toRfc3339(document.getElementById('audit-since-filter').value);
        const until = HookExecutorClient.toRfc3339(document.getElementById('audit-until-filter').value);
        if (action) params.append('action', action);
        if (ip) params.append('client_ip', ip);
        if (apiKey) params.append('api_key', apiKey);
        if (since) params.append('since', since);
        if (until) params.append('until', until);
        return await this.apiFetch(`/audit-logs?${params.toString()}`);
    }

    async loadAuditLogs() {
        if (!this.state.profile?.is_master) return;
        try {
            await this.auditCache.loadFirstChunk();
            this.renderAuditLogsTable();
            this.updateAuditPaginationUI();
        } catch {}
    }

    clearAuditFilters() {
        ['audit-action-filter', 'audit-ip-filter', 'audit-key-filter', 'audit-since-filter', 'audit-until-filter']
            .forEach(id => { document.getElementById(id).value = ''; });
        this.loadAuditLogs();
    }

    // ───────────────────────────────────────────────────────
    // UI Primitives
    // ───────────────────────────────────────────────────────
    showLogin() {
        document.getElementById('login-screen').classList.remove('hidden');
        document.getElementById('dashboard-container').classList.add('hidden');
    }

    showDashboard() {
        document.getElementById('login-screen').classList.add('hidden');
        document.getElementById('dashboard-container').classList.remove('hidden');
    }

    showToast(message, type = 'info') {
        const container = document.getElementById('toast-container');
        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        toast.setAttribute('role', type === 'error' ? 'alert' : 'status');
        toast.textContent = message || 'Unexpected error';

        let dismissed = false;
        const dismiss = () => {
            if (dismissed) return;
            dismissed = true;
            toast.classList.remove('visible');
            setTimeout(() => toast.remove(), 300);
        };
        toast.addEventListener('click', dismiss);

        container.appendChild(toast);
        requestAnimationFrame(() => toast.classList.add('visible'));
        setTimeout(dismiss, type === 'error' ? 5000 : 3500);
    }

    async copyToClipboard(text) {
        if (window.isSecureContext && navigator.clipboard) {
            await navigator.clipboard.writeText(text);
            return;
        }
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.className = 'clipboard-buffer';
        document.body.appendChild(textarea);
        textarea.focus();
        textarea.select();
        try {
            if (!document.execCommand('copy')) throw new Error('execCommand returned false');
        } finally {
            document.body.removeChild(textarea);
        }
    }

    async copyHookWebhookUrl(hookId) {
        const hook = this.state.hooks.find(h => h.id === hookId);
        if (!hook) return;
        const url = HookExecutorClient.deriveWebhookUrl(hook.webhook_path);
        try {
            await this.copyToClipboard(url);
            this.showToast(`Execution URL copied: ${url}`, 'success');
        } catch {
            this.showToast(`Could not copy automatically — the execution URL is ${url}`, 'error');
        }
    }

    showConfirmModal({ title = 'Are you sure?', message = '', confirmText = 'Confirm', cancelText = 'Cancel', danger = false } = {}) {
        const modal = document.getElementById('confirm-modal');
        const titleEl = document.getElementById('confirm-modal-title');
        const messageEl = document.getElementById('confirm-modal-message');
        const confirmBtn = document.getElementById('confirm-modal-confirm');
        const cancelBtn = document.getElementById('confirm-modal-cancel');

        titleEl.textContent = title;
        messageEl.textContent = message;
        confirmBtn.textContent = confirmText;
        cancelBtn.textContent = cancelText;
        confirmBtn.className = `btn ${danger ? 'btn-danger' : 'btn-primary'}`;

        modal.classList.remove('hidden');

        return new Promise((resolve) => {
            const cleanup = (result) => {
                modal.classList.add('hidden');
                confirmBtn.removeEventListener('click', onConfirm);
                cancelBtn.removeEventListener('click', onCancel);
                modal.removeEventListener('click', onBackdropClick);
                document.removeEventListener('keydown', onKeydown);
                resolve(result);
            };
            const onConfirm = () => cleanup(true);
            const onCancel = () => cleanup(false);
            const onBackdropClick = (e) => { if (e.target === modal) cleanup(false); };
            const onKeydown = (e) => {
                if (e.key === 'Escape') cleanup(false);
                if (e.key === 'Enter' && !danger) cleanup(true);
            };

            confirmBtn.addEventListener('click', onConfirm);
            cancelBtn.addEventListener('click', onCancel);
            modal.addEventListener('click', onBackdropClick);
            document.addEventListener('keydown', onKeydown);
            (danger ? cancelBtn : confirmBtn).focus();
        });
    }

    openAuthHelpDrawer() {
        document.getElementById('drawer-backdrop').classList.remove('hidden');
        document.getElementById('auth-help-drawer').classList.remove('hidden');
    }

    closeAuthHelpDrawer() {
        document.getElementById('drawer-backdrop').classList.add('hidden');
        document.getElementById('auth-help-drawer').classList.add('hidden');
    }

    wireRowSelection({ tbodySelector, selectAllId, deleteBtnId, deleteBtnLabel, selectedSet, onDeleteSelected }) {
        const selectAllEl = document.getElementById(selectAllId);
        const deleteBtn = document.getElementById(deleteBtnId);
        const rowCheckboxes = () => [...document.querySelectorAll(`${tbodySelector} .row-select`)];

        const updateControls = () => {
            const boxes = rowCheckboxes();
            const checkedCount = boxes.filter(cb => cb.checked).length;
            selectAllEl.checked = boxes.length > 0 && checkedCount === boxes.length;
            selectAllEl.indeterminate = checkedCount > 0 && checkedCount < boxes.length;
            deleteBtn.classList.toggle('hidden', selectedSet.size === 0);
            deleteBtn.textContent = selectedSet.size > 0 ? `${deleteBtnLabel} (${selectedSet.size})` : deleteBtnLabel;
        };

        rowCheckboxes().forEach(cb => {
            cb.checked = selectedSet.has(cb.dataset.id);
            cb.addEventListener('change', () => {
                if (cb.checked) selectedSet.add(cb.dataset.id); else selectedSet.delete(cb.dataset.id);
                updateControls();
            });
        });

        selectAllEl.onchange = () => {
            rowCheckboxes().forEach(cb => {
                cb.checked = selectAllEl.checked;
                if (cb.checked) selectedSet.add(cb.dataset.id); else selectedSet.delete(cb.dataset.id);
            });
            updateControls();
        };

        deleteBtn.onclick = () => onDeleteSelected();
        updateControls();
    }

    // ───────────────────────────────────────────────────────
    // Rendering — Executions
    // ───────────────────────────────────────────────────────
    statusBadge(status) {
        const cls = { SUCCESS: 'badge-success', FAILED: 'badge-failed', TIMEOUT: 'badge-timeout' }[status] || 'badge-scope';
        return `<span class="badge ${cls}">${escapeHtml(status)}</span>`;
    }

    async renderStats() {
        const [total, success, failed, timeout] = await Promise.all([
            this.fetchExecutionStatusCount(null),
            this.fetchExecutionStatusCount('SUCCESS'),
            this.fetchExecutionStatusCount('FAILED'),
            this.fetchExecutionStatusCount('TIMEOUT')
        ]);

        const durations = this.execCache.items.map(e => e.duration_ms).filter(d => typeof d === 'number');
        const avg = durations.length ? Math.round(durations.reduce((a, b) => a + b, 0) / durations.length) : null;

        document.getElementById('stat-total').textContent = total;
        document.getElementById('stat-success').textContent = success;
        document.getElementById('stat-failed').textContent = failed;
        document.getElementById('stat-timeout').textContent = timeout;
        document.getElementById('stat-duration').textContent = avg === null ? '–' : formatDuration(avg);
    }

    renderExecutionsTable() {
        const tbody = document.getElementById('executions-table-body');
        const rows = this.execCache.currentPageItems;

        if (rows.length === 0) {
            tbody.innerHTML = '<tr><td colspan="9" class="text-center text-muted">No executions recorded.</td></tr>';
        } else {
            tbody.innerHTML = rows.map(e => `
                <tr>
                    <td><input type="checkbox" class="row-select" data-id="${escapeHtml(e.id)}" aria-label="Select execution of ${escapeHtml(e.hook_name)}"></td>
                    <td class="text-sm">${escapeHtml(formatTimestamp(e.timestamp))}</td>
                    <td><strong>${escapeHtml(e.hook_name)}</strong></td>
                    <td class="text-sm">${e.api_key_name ? escapeHtml(e.api_key_name) : '<span class="text-muted">(keyless)</span>'}</td>
                    <td>${this.statusBadge(e.status)}</td>
                    <td class="font-mono text-sm">${e.exit_code === null || e.exit_code === undefined ? '–' : e.exit_code}</td>
                    <td class="text-sm">${formatDuration(e.duration_ms)}</td>
                    <td class="font-mono text-sm">${e.caller_ip ? escapeHtml(e.caller_ip) : '<span class="text-muted">–</span>'}</td>
                    <td class="row-actions">
                        <div class="row-actions-group">
                            <button type="button" class="btn btn-sm btn-secondary" data-action="open-execution" data-execution-id="${escapeHtml(e.id)}">View</button>
                            <button type="button" class="btn btn-sm btn-danger" data-action="delete-execution" data-execution-id="${escapeHtml(e.id)}">Delete</button>
                        </div>
                    </td>
                </tr>
            `).join('');
        }

        this.wireRowSelection({
            tbodySelector: '#executions-table-body', selectAllId: 'select-all-executions',
            deleteBtnId: 'delete-selected-executions', deleteBtnLabel: 'Delete Selected',
            selectedSet: this.state.selectedExecutionIds,
            onDeleteSelected: () => this.batchDeleteExecutions()
        });
    }

    updateExecPaginationUI() {
        const cache = this.execCache;
        document.getElementById('exec-btn-jump-back').disabled = !cache.hasPrevPage;
        document.getElementById('exec-btn-prev').disabled = !cache.hasPrevPage;
        document.getElementById('exec-btn-next').disabled = !cache.hasNextPage;
        document.getElementById('exec-btn-jump-forward').disabled = !cache.hasNextPage;

        const total = cache.totalPages ?? (cache.hasMoreOnServer ? `${cache.totalLocalPages}+` : cache.totalLocalPages);
        document.getElementById('exec-page-total').textContent = String(total);

        const input = document.getElementById('exec-page-input');
        input.disabled = false;
        if (document.activeElement !== input) input.value = String(cache.currentPage);
        if (typeof total === 'number') input.max = String(total);

        const countLabel = document.getElementById('exec-total-count');
        if (countLabel) countLabel.textContent = cache.totalCount !== null ? `${cache.totalCount} total` : '';

        const pageSizeSelect = document.getElementById('exec-page-size');
        if (pageSizeSelect && document.activeElement !== pageSizeSelect) {
            pageSizeSelect.value = String(cache.pageSize);
        }
    }

    async gotoExecPage(mutate) {
        if (this._execPaginationBusy) return;
        this._execPaginationBusy = true;

        const spinner = document.getElementById('exec-pagination-spinner');
        const controls = ['exec-btn-jump-back', 'exec-btn-prev', 'exec-page-input', 'exec-btn-next', 'exec-btn-jump-forward', 'exec-page-size']
            .map(id => document.getElementById(id));
        spinner.classList.remove('hidden');
        controls.forEach(el => { el.disabled = true; });
        try {
            await mutate(this.execCache);
            this.renderExecutionsTable();
        } catch {
        } finally {
            spinner.classList.add('hidden');
            this.updateExecPaginationUI();
            this._execPaginationBusy = false;
        }
    }

    // ───────────────────────────────────────────────────────
    // Rendering — Run a Hook
    // ───────────────────────────────────────────────────────
    openRunHookModal(hookId) {
        const hook = this.state.hooks.find(h => h.id === hookId);
        if (!hook) return;

        document.getElementById('run-hook-modal-hook-id').value = hook.id;
        document.getElementById('run-hook-modal-title').textContent = `Run "${hook.name}"`;
        document.getElementById('run-hook-modal-result').classList.add('hidden');
        const errBox = document.getElementById('run-hook-modal-payload-error');
        errBox.textContent = '';
        errBox.classList.add('hidden');

        document.getElementById('run-hook-modal-meta').innerHTML = `
            <div class="font-mono text-sm">${escapeHtml(hook.script_path)}</div>
            <div class="text-muted text-sm">Timeout: ${hook.default_timeout_seconds}s${hook.description ? ' · ' + escapeHtml(hook.description) : ''}</div>
            ${hook.run_as_user ? `<div class="mt-2">${this.privilegeBadge(hook.run_as_user)}</div>` : ''}
        `;

        const params = document.getElementById('run-hook-modal-params');
        if (hook.parameters.length === 0) {
            params.innerHTML = '<p class="text-muted text-sm">This hook takes no parameters.</p>';
        } else {
            params.innerHTML = hook.parameters.map(p => `
                <div class="param-info-row">
                    <span class="font-mono text-sm">${escapeHtml(p.param_key)}${p.is_required && p.default_value === null ? ' <span>*</span>' : ''}</span>
                    <span class="text-muted text-sm">${p.default_value !== null ? 'default: ' + escapeHtml(p.default_value) : (p.is_required ? 'required' : 'optional')}${p.description ? ' · ' + escapeHtml(p.description) : ''}</span>
                </div>
            `).join('');
        }

        document.getElementById('run-hook-modal-payload').value = hook.sample_payload_json || '{}';
        document.getElementById('run-hook-modal').classList.remove('hidden');
    }

    collectRunParameters() {
        const payloadInput = document.getElementById('run-hook-modal-payload');
        const payloadError = document.getElementById('run-hook-modal-payload-error');
        payloadError.textContent = '';
        payloadError.classList.add('hidden');
        const raw = payloadInput.value.trim();
        if (raw === '') return {};
        try {
            const parsed = JSON.parse(raw);
            if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
                throw new Error('Payload must be a JSON object');
            }
            return parsed;
        } catch (e) {
            payloadError.textContent = `Invalid JSON payload: ${e.message}`;
            payloadError.classList.remove('hidden');
            return null;
        }
    }

    // Assigns script output strictly via textContent to prevent XSS from captured stdout/stderr.
    outputBlock(label, content) {
        const group = document.createElement('div');
        group.className = 'output-group';

        const caption = document.createElement('span');
        caption.className = 'output-label';
        caption.textContent = label;

        const pre = document.createElement('pre');
        pre.className = 'output-block';
        if (content !== null && content !== undefined && content.length > 0) {
            pre.textContent = content;
        } else {
            const empty = document.createElement('span');
            empty.className = 'text-muted';
            empty.textContent = '(empty)';
            pre.appendChild(empty);
        }

        group.append(caption, pre);
        return group;
    }

    renderResultView(container, { headerHtml = '', headerClass = 'result-header', noteText = null, errorText = null, blocks = [] }) {
        container.replaceChildren();

        if (headerHtml) {
            const header = document.createElement('div');
            header.className = headerClass;
            header.innerHTML = headerHtml;
            container.appendChild(header);
        }
        if (noteText) {
            const note = document.createElement('p');
            note.className = 'subtitle';
            note.textContent = noteText;
            container.appendChild(note);
        }
        if (errorText) {
            const message = document.createElement('p');
            message.className = 'message error';
            message.textContent = errorText;
            container.appendChild(message);
        }
        for (const block of blocks) {
            container.appendChild(block);
        }
    }

    async executeHook(e) {
        e.preventDefault();
        const hookId = document.getElementById('run-hook-modal-hook-id').value;
        if (!hookId) return;
        const parameters = this.collectRunParameters();
        if (parameters === null) return;

        const btn = document.getElementById('run-hook-modal-execute-btn');
        btn.disabled = true;
        btn.textContent = 'Launching...';
        try {
            const res = await this.apiFetch(`/hooks/${hookId}/execute`, {
                method: 'POST',
                body: JSON.stringify({ parameters })
            });

            const panel = document.getElementById('run-hook-modal-result');
            panel.classList.remove('hidden');
            this.renderResultView(panel, {
                headerHtml: `
                    ${this.statusBadge(res.status)}
                    <span class="text-sm text-muted">exit ${escapeHtml(res.exit_code === null ? '–' : res.exit_code)} · ${escapeHtml(formatDuration(res.duration_ms))}</span>
                `,
                blocks: [
                    this.outputBlock('stdout', res.stdout),
                    this.outputBlock('stderr', res.stderr)
                ]
            });
            this.showToast(`Execution finished: ${res.status}`, res.status === 'SUCCESS' ? 'success' : 'error');
            this.loadExecutions();
        } catch {
        } finally {
            btn.disabled = false;
            btn.textContent = 'Launch';
        }
    }

    async testHook() {
        const hookId = document.getElementById('run-hook-modal-hook-id').value;
        if (!hookId) return;
        const parameters = this.collectRunParameters();
        if (parameters === null) return;

        try {
            const res = await this.apiFetch(`/hooks/${hookId}/test`, {
                method: 'POST',
                body: JSON.stringify({ parameters })
            });

            const envRows = res.command
                ? Object.entries(res.command.env).map(([k, v]) => `${k}=${v}`).join('\n')
                : '';
            const argList = res.command && res.command.args.length
                ? res.command.args.map((a, i) => `argv[${i + 1}] = ${a}`).join('\n')
                : '(none)';

            const panel = document.getElementById('run-hook-modal-result');
            panel.classList.remove('hidden');
            this.renderResultView(panel, {
                headerHtml: `
                    <span class="badge ${res.would_execute ? 'badge-success' : 'badge-failed'}">
                        ${res.would_execute ? 'DRY RUN OK' : 'BLOCKED'}
                    </span>
                    <span class="text-sm text-muted">timeout ${escapeHtml(res.timeout_seconds)}s</span>
                    ${res.command && res.command.run_as_user ? this.privilegeBadge(res.command.run_as_user) : ''}
                `,
                errorText: res.blocking_reason || null,
                blocks: res.command ? [
                    this.outputBlock('command', res.command.program),
                    this.outputBlock('positional arguments', argList),
                    this.outputBlock('environment', envRows)
                ] : []
            });
            this.showToast(res.would_execute ? 'Dry run resolved successfully' : 'Dry run blocked', res.would_execute ? 'success' : 'error');
        } catch {}
    }

    async openExecutionModal(id) {
        try {
            const e = await this.apiFetch(`/executions/${id}`);
            const paramRows = Object.entries(e.parameters || {}).length
                ? Object.entries(e.parameters).map(([k, v]) => `${k} = ${v}`).join('\n')
                : '(none)';

            this.renderResultView(document.getElementById('execution-modal-body'), {
                headerClass: 'kv-grid',
                headerHtml: `
                    <div class="kv-item"><span class="kv-key">Hook</span><span class="kv-value">${escapeHtml(e.hook_name)}</span></div>
                    <div class="kv-item"><span class="kv-key">API Key</span><span class="kv-value">${e.api_key_name ? escapeHtml(e.api_key_name) : '<span class="text-muted">(keyless invocation)</span>'}</span></div>
                    <div class="kv-item"><span class="kv-key">Status</span><span class="kv-value">${this.statusBadge(e.status)}</span></div>
                    <div class="kv-item"><span class="kv-key">Exit code</span><span class="kv-value font-mono">${escapeHtml(e.exit_code === null ? '–' : e.exit_code)}</span></div>
                    <div class="kv-item"><span class="kv-key">Duration</span><span class="kv-value">${escapeHtml(formatDuration(e.duration_ms))}</span></div>
                    <div class="kv-item"><span class="kv-key">Started</span><span class="kv-value">${escapeHtml(formatTimestamp(e.timestamp))}</span></div>
                    <div class="kv-item"><span class="kv-key">Caller IP</span><span class="kv-value font-mono">${e.caller_ip ? escapeHtml(e.caller_ip) : '<span class="text-muted">–</span>'}</span></div>
                    <div class="kv-item"><span class="kv-key">Execution ID</span><span class="kv-value font-mono text-sm">${escapeHtml(e.id)}</span></div>
                `,
                blocks: [
                    this.outputBlock('parameters', paramRows),
                    this.outputBlock('stdout', e.stdout),
                    this.outputBlock('stderr', e.stderr)
                ]
            });
            document.getElementById('execution-modal').classList.remove('hidden');
        } catch {}
    }

    async deleteExecution(id) {
        const ok = await this.showConfirmModal({
            title: 'Delete Execution',
            message: 'Delete this execution record and its captured output?',
            confirmText: 'Delete',
            danger: true
        });
        if (!ok) return;
        try {
            await this.apiFetch(`/executions/${id}`, { method: 'DELETE' });
            this.showToast('Execution deleted', 'success');
            this.loadExecutions();
        } catch {}
    }

    async batchDeleteExecutions() {
        const ids = [...this.state.selectedExecutionIds];
        if (ids.length === 0) return;
        const ok = await this.showConfirmModal({
            title: 'Delete Selected Executions',
            message: `Delete ${ids.length} selected execution record${ids.length === 1 ? '' : 's'}? This cannot be undone.`,
            confirmText: 'Delete',
            danger: true
        });
        if (!ok) return;

        const results = await Promise.allSettled(ids.map(id => this.apiFetch(`/executions/${id}`, { method: 'DELETE' })));
        this.reportBatchResult(results, ids.length, 'execution');
        this.loadExecutions();
    }

    reportBatchResult(results, count, noun) {
        const failed = results.filter(r => r.status === 'rejected').length;
        this.showToast(
            failed === 0
                ? `${count} ${noun}${count === 1 ? '' : 's'} deleted`
                : `${count - failed} of ${count} deleted; ${failed} failed`,
            failed === 0 ? 'success' : 'error'
        );
    }

    // ───────────────────────────────────────────────────────
    // Rendering — Hooks
    // ───────────────────────────────────────────────────────
    privilegeBadge(runAsUser) {
        if (!runAsUser) return '<span class="text-muted text-sm">daemon user</span>';
        return `<span class="badge badge-elevated" title="Runs via sudo -n -u ${escapeHtml(runAsUser)} --">⬆ ${escapeHtml(runAsUser)}</span>`;
    }

    showHookLogs(hookId) {
        const hook = this.state.hooks.find(h => h.id === hookId);
        if (!hook) return;
        this.activateTab(document.querySelector('.tab-btn[data-tab="executions"]'));
        document.getElementById('exec-hook-filter').value = hook.name;
        this.loadExecutions();
    }

    canEditHook(h) {
        const p = this.state.profile;
        if (!p) return false;
        return Boolean(p.is_master || h.is_owner || (p.can_manage_keys && h.can_manage));
    }

    canDeleteHook(h) {
        const p = this.state.profile;
        if (!p) return false;
        return Boolean(p.is_master || h.is_owner);
    }

    hookAuthModeBadge(mode) {
        const labels = {
            CANONICAL_V1: ['badge-scope', 'Signed'],
            API_KEY_ONLY: ['badge-scope', 'Bearer'],
            HMAC_ONLY: ['badge-timeout', 'Webhook HMAC'],
            NONE: ['badge-success', 'Public']
        };
        const [cls, label] = labels[mode] || ['badge-scope', escapeHtml(mode)];
        return `<span class="badge ${cls}" title="${escapeHtml(mode)}">${label}</span>`;
    }

    renderHooksTable() {
        const tbody = document.getElementById('hooks-table-body');
        const rawFilter = document.getElementById('hooks-name-filter')?.value.trim().toLowerCase() || '';
        const hooks = rawFilter
            ? this.state.hooks.filter(h =>
                h.name.toLowerCase().includes(rawFilter) || (h.description || '').toLowerCase().includes(rawFilter))
            : this.state.hooks;

        if (this.state.hooks.length === 0) {
            tbody.innerHTML = '<tr><td colspan="9" class="text-center text-muted">No hooks defined.</td></tr>';
        } else if (hooks.length === 0) {
            tbody.innerHTML = '<tr><td colspan="9" class="text-center text-muted">No hooks match this filter.</td></tr>';
        } else {
            tbody.innerHTML = hooks.map(h => {
                if (h.is_deleted) {
                    const isMaster = Boolean(this.state.profile?.is_master);
                    return `
                    <tr class="row-deleted">
                        <td></td>
                        <td><strong>${escapeHtml(h.name)}</strong> <span class="badge badge-timeout" title="Deleted ${h.deleted_at ? escapeHtml(h.deleted_at) : ''}${h.deleted_by ? ' by ' + escapeHtml(h.deleted_by) : ''}">Trashed</span></td>
                        <td class="font-mono text-sm truncate">${escapeHtml(h.script_path)}</td>
                        <td>${this.privilegeBadge(h.run_as_user)}</td>
                        <td class="text-sm">${h.default_timeout_seconds}s</td>
                        <td>${this.hookAuthModeBadge(h.auth_mode)}</td>
                        <td class="text-sm">${h.parameters.length}</td>
                        <td class="text-muted text-sm">–</td>
                        <td class="row-actions">
                            <div class="row-actions-group">
                                <button type="button" class="btn btn-sm btn-secondary" data-action="restore-hook" data-hook-id="${escapeHtml(h.id)}" ${isMaster ? '' : 'disabled'}
                                    title="${isMaster ? 'Restore this hook out of the trash' : 'Master keys only'}">Restore</button>
                                <button type="button" class="btn btn-sm btn-danger" data-action="purge-hook" data-hook-id="${escapeHtml(h.id)}" ${isMaster ? '' : 'disabled'}
                                    title="${isMaster ? 'Permanently drop this hook and its full history — cannot be undone' : 'Master keys only'}">Purge</button>
                            </div>
                        </td>
                    </tr>`;
                }

                const editable = this.canEditHook(h);
                const deletable = this.canDeleteHook(h);
                const editHint = editable
                    ? 'Edit this hook'
                    : 'Requires being the hook owner, or Manage Keys plus a Manage grant on this hook';
                const deleteHint = deletable
                    ? 'Delete this hook'
                    : 'Only the hook owner or the Master key may delete a hook (§3)';

                const canRun = h.can_execute && h.is_active;
                const runTitle = !h.is_active
                    ? `Cannot run: ${h.disabled_reason || 'Hook is deactivated'}`
                    : (h.can_execute ? 'Review the payload, then dry-run or execute' : 'Requires execute permission');

                const rights = [
                    h.is_owner ? '<span class="badge badge-scope badge-scope-master" title="You own this hook: you may edit, rename and delete it">Owner</span>' : '',
                    h.can_execute ? '<span class="badge badge-scope">Execute</span>' : '',
                    h.can_manage ? '<span class="badge badge-scope">Manage</span>' : '',
                    h.can_view_execution ? '<span class="badge badge-scope" title="May read this hook\'s execution history">History</span>' : ''
                ].filter(Boolean).join('') || '<span class="text-muted text-sm">None</span>';

                return `
                <tr>
                    <td>${deletable ? `<input type="checkbox" class="row-select" data-id="${escapeHtml(h.id)}" aria-label="Select hook ${escapeHtml(h.name)}">` : ''}</td>
                    <td class="hook-name-cell">
                        <strong>${escapeHtml(h.name)}</strong>
                        ${!h.is_active ? `<span class="badge badge-timeout" title="${escapeHtml(h.disabled_reason || 'Hook is deactivated')}">Deactivated</span>` : ''}
                        <button type="button" class="btn-icon-inline" data-action="copy-hook-url" data-hook-id="${escapeHtml(h.id)}"
                            title="Copy execution URL (${escapeHtml(h.webhook_path)})" aria-label="Copy execution URL for ${escapeHtml(h.name)}">🔗</button>
                    </td>
                    <td class="font-mono text-sm truncate">${escapeHtml(h.script_path)}</td>
                    <td>${this.privilegeBadge(h.run_as_user)}</td>
                    <td class="text-sm">${h.default_timeout_seconds}s</td>
                    <td>${this.hookAuthModeBadge(h.auth_mode)}</td>
                    <td class="text-sm">${h.parameters.length}</td>
                    <td><div class="scope-badges">${rights}</div></td>
                    <td class="row-actions">
                        <div class="row-actions-group">
                            <button type="button" class="btn btn-sm btn-primary" data-action="run-hook" data-hook-id="${escapeHtml(h.id)}" ${canRun ? '' : 'disabled'}
                                title="${escapeHtml(runTitle)}">Run</button>
                            <button type="button" class="btn btn-sm btn-secondary" data-action="logs-hook" data-hook-id="${escapeHtml(h.id)}">Logs</button>
                            <button type="button" class="btn btn-sm btn-secondary" data-action="params-hook" data-hook-id="${escapeHtml(h.id)}" ${editable ? '' : 'disabled'} title="${escapeHtml(editHint)}">Parameters</button>
                            <button type="button" class="btn btn-sm btn-secondary" data-action="edit-hook" data-hook-id="${escapeHtml(h.id)}" ${editable ? '' : 'disabled'} title="${escapeHtml(editHint)}">Edit</button>
                            <button type="button" class="btn btn-sm btn-danger" data-action="delete-hook" data-hook-id="${escapeHtml(h.id)}" ${deletable ? '' : 'disabled'} title="${escapeHtml(deleteHint)}">Delete</button>
                        </div>
                    </td>
                </tr>`;
            }).join('');
        }

        this.wireRowSelection({
            tbodySelector: '#hooks-table-body', selectAllId: 'select-all-hooks',
            deleteBtnId: 'delete-selected-hooks', deleteBtnLabel: 'Delete Selected',
            selectedSet: this.state.selectedHookIds,
            onDeleteSelected: () => this.batchDeleteHooks()
        });
    }

    async restoreHook(id) {
        try {
            await this.apiFetch(`/hooks/${id}/restore`, { method: 'POST' });
            this.showToast('Hook restored from the trash', 'success');
            this.loadHooks();
        } catch {}
    }

    async hardDeleteHook(id) {
        const hook = this.state.hooks.find(h => h.id === id);
        const ok = await this.showConfirmModal({
            title: 'Permanently Delete Hook',
            message: `Permanently delete "${hook ? hook.name : id}" and its entire execution history? This cannot be undone.`,
            confirmText: 'Purge Permanently',
            danger: true
        });
        if (!ok) return;
        try {
            await this.apiFetch(`/hooks/${id}?hard=true`, { method: 'DELETE' });
            this.showToast('Hook permanently deleted', 'success');
            this.loadHooks();
        } catch {}
    }

    async purgeDeletedHooksNow() {
        const ok = await this.showConfirmModal({
            title: 'Purge Deleted Hooks',
            message: 'Permanently drop every trashed hook past the configured retention window, along with its full execution history? This cannot be undone.',
            confirmText: 'Purge',
            danger: true
        });
        if (!ok) return;
        try {
            const res = await this.apiFetch('/system/purge-hooks', { method: 'POST' });
            this.showToast(`Purged ${res.purged} deleted hook(s)`, 'success');
            this.loadHooks();
        } catch {}
    }

    static computeCommandPreview(scriptPath, runAsUser, declaredParams, samplePayloadRaw, argsTemplate) {
        let sample = {};
        if (samplePayloadRaw && samplePayloadRaw.trim()) {
            try {
                const parsed = JSON.parse(samplePayloadRaw);
                if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) sample = parsed;
            } catch {}
        }

        const resolved = declaredParams.map(p => {
            const key = p.param_key;
            if (Object.prototype.hasOwnProperty.call(sample, key)) return [key, String(sample[key])];
            if (p.default_value !== null && p.default_value !== undefined) return [key, p.default_value];
            return [key, `<${key}>`];
        });

        const quote = (v) => `"${String(v).replace(/"/g, '\\"')}"`;
        const path = scriptPath && scriptPath.trim() ? scriptPath.trim() : '<script_path>';

        let argv;
        if (argsTemplate && argsTemplate.trim()) {
            const lookup = new Map(resolved);
            argv = argsTemplate.trim().split(/\s+/).map(token => quote(
                token.replace(
                    /\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
                    (_match, braced, bare) => {
                        const name = braced || bare;
                        return lookup.has(name) ? lookup.get(name) : `<${name}>`;
                    }
                )
            ));
        } else {
            argv = resolved.map(([, v]) => quote(v));
        }

        let command = runAsUser && runAsUser.trim() ? `sudo -n -u ${runAsUser.trim()} -- ${path}` : path;
        if (argv.length) command += ` ${argv.join(' ')}`;

        const envLines = resolved.map(([k, v]) => `HOOK_PARAM_${k.toUpperCase()}=${quote(v)}`);
        return envLines.length ? `${envLines.join('\n')}\n${command}` : command;
    }

    static deriveInitialParameters(samplePayloadRaw) {
        let sample = {};
        if (samplePayloadRaw && samplePayloadRaw.trim()) {
            try {
                const parsed = JSON.parse(samplePayloadRaw);
                if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) sample = parsed;
            } catch {}
        }

        return Object.entries(sample)
            .filter(([key, value]) => {
                const flat = value === null || ['string', 'number', 'boolean'].includes(typeof value);
                return flat && executorIsValidParamKey(key);
            })
            .map(([key, value]) => ({
                param_key: key,
                description: null,
                default_value: String(value),
                is_required: true
            }));
    }

    renderCommandPreview(fieldPrefix, previewId, hookId) {
        const scriptPath = document.getElementById(`${fieldPrefix}-script-path`)?.value || '';
        const runAsUser = document.getElementById(`${fieldPrefix}-run-as-user`)?.value || '';
        const sampleRaw = document.getElementById(`${fieldPrefix}-sample-payload`)?.value || '';
        const argsTemplate = document.getElementById(`${fieldPrefix}-args-template`)?.value || '';
        const hook = hookId ? this.state.hooks.find(h => h.id === hookId) : null;
        const preview = document.getElementById(previewId);
        if (preview) {
            preview.textContent = HookExecutorClient.computeCommandPreview(
                scriptPath, runAsUser, hook ? hook.parameters : [], sampleRaw, argsTemplate
            );
        }
    }

    collectHookAuthPayload(forCreate) {
        const mode = document.getElementById('edit-hook-auth-mode').value;
        const payload = { auth_mode: mode };
        if (mode === 'HMAC_ONLY') {
            const secret = document.getElementById('edit-hook-hmac-secret').value;
            if (forCreate || secret !== '') payload.hmac_secret = secret;
            payload.signature_header = document.getElementById('edit-hook-signature-header').value;
            payload.signature_prefix = document.getElementById('edit-hook-signature-prefix').value;
        }
        if (mode === 'CANONICAL_V1') {
            payload.canonical_template = document.getElementById('edit-hook-canonical-template').value;
        }
        return payload;
    }

    async openEditHookModal(id = null) {
        const h = id ? this.state.hooks.find(h => h.id === id) : null;
        if (id && !h) return;

        document.getElementById('edit-hook-modal-title').textContent = h ? 'Edit Hook' : 'Create Hook';
        document.getElementById('edit-hook-submit-btn').textContent = h ? 'Save Changes' : 'Create Hook';

        const deactivatedBanner = document.getElementById('edit-hook-deactivated-banner');
        if (deactivatedBanner) {
            if (h && !h.is_active) {
                deactivatedBanner.textContent = `⚠️ This hook is deactivated (${h.disabled_reason || 'SSH target was deleted'}). Select a valid SSH target or choose Local mode and save to reactivate it.`;
                deactivatedBanner.classList.remove('hidden');
            } else {
                deactivatedBanner.textContent = '';
                deactivatedBanner.classList.add('hidden');
            }
        }

        document.getElementById('edit-hook-id').value = h ? h.id : '';
        document.getElementById('edit-hook-name').value = h ? h.name : '';
        document.getElementById('edit-hook-script-path').value = h ? h.script_path : '';
        document.getElementById('edit-hook-args-template').value = h ? (h.args_template || '') : '';
        document.getElementById('edit-hook-stdout-log-mode').value = h ? (h.stdout_log_mode || 'full') : 'full';
        document.getElementById('edit-hook-timeout').value = h ? h.default_timeout_seconds : 30;
        document.getElementById('edit-hook-run-as-user').value = h ? (h.run_as_user || '') : '';
        document.getElementById('edit-hook-description').value = h ? (h.description || '') : '';

        this.applyLegacyAuthModeOption(h ? h.auth_mode : null);
        document.getElementById('edit-hook-auth-mode').value = h ? h.auth_mode : 'CANONICAL_V1';
        document.getElementById('edit-hook-hmac-secret').value = '';
        document.getElementById('edit-hook-hmac-secret-status').textContent = h
            ? (h.hmac_secret_configured
                ? 'A secret is currently configured. Enter a new value to rotate it.'
                : 'No secret is configured yet — required before this mode can accept a keyless caller.')
            : 'Required before this mode can accept a keyless caller.';
        document.getElementById('edit-hook-signature-header').value = h ? (h.signature_header || '') : '';
        document.getElementById('edit-hook-signature-prefix').value = h ? (h.signature_prefix || '') : '';
        document.getElementById('edit-hook-canonical-template').value = h ? (h.canonical_template || '') : '';
        document.getElementById('edit-hook-sample-payload').value = h ? (h.sample_payload_json || '') : '';
        this.syncHookAuthFields('edit-hook');
        this.renderCommandPreview('edit-hook', 'edit-hook-command-preview', h ? h.id : null);

        document.getElementById('edit-hook-execution-type').value = h ? h.execution_type : 'LOCAL';
        const p = this.state.profile;
        const canListSshTargets = Boolean(p?.is_master || p?.can_manage_ssh || p?.can_manage_hooks);
        const targetsLoaded = canListSshTargets ? await this.loadSshTargets() : false;
        const sshOption = document.querySelector('#edit-hook-execution-type option[value="SSH"]');
        if (sshOption) {
            sshOption.disabled = !targetsLoaded;
            sshOption.title = targetsLoaded
                ? ''
                : 'Requires Master, can_manage_hooks, or can_manage_ssh to select an SSH target';
        }
        this.populateHookSshTargetSelect(h ? h.ssh_target_id : null);
        this.syncHookExecutionFields();

        this.applyRunAsUserGuard();
        this.applyKeylessHooksGuard();
        document.getElementById('edit-hook-modal').classList.remove('hidden');
    }

    async submitHookConfig(e) {
        e.preventDefault();
        const id = document.getElementById('edit-hook-id').value;
        const forCreate = !id;
        const name = document.getElementById('edit-hook-name').value.trim();
        if (!/^[A-Za-z0-9._~-]+$/.test(name)) {
            this.showToast("Hook name may only contain letters, digits, '.', '_', '-', and '~' — no '/' or spaces.", 'error');
            return;
        }
        const samplePayloadJson = document.getElementById('edit-hook-sample-payload').value;
        const payload = {
            name,
            script_path: document.getElementById('edit-hook-script-path').value,
            default_timeout_seconds: parseInt(document.getElementById('edit-hook-timeout').value, 10),
            run_as_user: document.getElementById('edit-hook-run-as-user').value.trim(),
            description: document.getElementById('edit-hook-description').value,
            args_template: document.getElementById('edit-hook-args-template').value,
            stdout_log_mode: document.getElementById('edit-hook-stdout-log-mode').value || 'full',
            sample_payload_json: samplePayloadJson,
            ...this.collectHookAuthPayload(forCreate)
        };

        const executionType = document.getElementById('edit-hook-execution-type').value;
        payload.execution_type = executionType;
        if (executionType === 'SSH') {
            payload.ssh_target_id = document.getElementById('edit-hook-ssh-target').value || null;
        }
        if (forCreate) {
            const parameters = HookExecutorClient.deriveInitialParameters(samplePayloadJson);
            if (parameters.length) payload.parameters = parameters;
        } else {
            const currentHook = (this.state.hooks || []).find(h => h.id === id);
            if (currentHook && !currentHook.is_active) payload.is_active = true;
        }
        try {
            if (forCreate) {
                const created = await this.apiFetch('/hooks', { method: 'POST', body: JSON.stringify(payload) });
                this.showToast(`Hook '${created.name}' created`, 'success');
            } else {
                await this.apiFetch(`/hooks/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
                this.showToast('Hook updated', 'success');
            }
            document.getElementById('edit-hook-modal').classList.add('hidden');
            this.loadHooks();
        } catch {}
    }

    async deleteHook(id) {
        const hook = this.state.hooks.find(h => h.id === id);
        const ok = await this.showConfirmModal({
            title: 'Delete Hook',
            message: `Delete the hook "${hook ? hook.name : id}"? Its parameters, permissions, and execution history are removed with it.`,
            confirmText: 'Delete',
            danger: true
        });
        if (!ok) return;
        try {
            await this.apiFetch(`/hooks/${id}`, { method: 'DELETE' });
            this.showToast('Hook deleted', 'success');
            this.loadHooks();
            this.loadExecutions();
        } catch {}
    }

    async batchDeleteHooks() {
        const ids = [...this.state.selectedHookIds];
        if (ids.length === 0) return;
        const ok = await this.showConfirmModal({
            title: 'Delete Selected Hooks',
            message: `Delete ${ids.length} selected hook${ids.length === 1 ? '' : 's'}? Their parameters, permissions, and history are removed too.`,
            confirmText: 'Delete',
            danger: true
        });
        if (!ok) return;

        const results = await Promise.allSettled(ids.map(id => this.apiFetch(`/hooks/${id}`, { method: 'DELETE' })));
        this.reportBatchResult(results, ids.length, 'hook');
        this.loadHooks();
        this.loadExecutions();
    }

    // ───────────────────────────────────────────────────────
    // Rendering — Hook Parameters Modal
    // ───────────────────────────────────────────────────────
    openParamsModal(hookId) {
        const hook = this.state.hooks.find(h => h.id === hookId);
        if (!hook) return;
        document.getElementById('params-modal-hook-id').value = hookId;
        document.getElementById('params-modal-title').textContent = `Parameters — ${hook.name}`;
        this.cancelParamEdit();
        this.renderParamsTable(hook);
        this.renderParamsModalPreview(hook);
        document.getElementById('params-modal').classList.remove('hidden');
    }

    renderParamsModalPreview(hook) {
        const preview = document.getElementById('params-modal-command-preview');
        if (preview) {
            preview.textContent = HookExecutorClient.computeCommandPreview(
                hook.script_path, hook.run_as_user, hook.parameters, hook.sample_payload_json || '', hook.args_template || ''
            );
        }
    }

    renderParamsTable(hook) {
        const tbody = document.getElementById('params-table-body');
        if (hook.parameters.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">No parameters declared.</td></tr>';
            return;
        }
        tbody.innerHTML = hook.parameters.map((p, i) => `
            <tr>
                <td class="text-muted text-sm">${i + 1}</td>
                <td class="font-mono">${escapeHtml(p.param_key)}</td>
                <td class="font-mono text-sm">${p.default_value === null ? '<span class="text-muted">–</span>' : escapeHtml(p.default_value)}</td>
                <td>${p.is_required ? '<span class="badge badge-scope">Required</span>' : '<span class="text-muted text-sm">Optional</span>'}</td>
                <td class="text-sm">${escapeHtml(p.description || '–')}</td>
                <td class="row-actions">
                    <div class="row-actions-group">
                        <button type="button" class="btn btn-sm btn-secondary" data-action="edit-param" data-hook-id="${escapeHtml(hook.id)}" data-param-id="${escapeHtml(p.id)}">Edit</button>
                        <button type="button" class="btn btn-sm btn-danger" data-action="delete-param" data-hook-id="${escapeHtml(hook.id)}" data-param-id="${escapeHtml(p.id)}">Delete</button>
                    </div>
                </td>
            </tr>
        `).join('');
    }

    editParameter(hookId, paramId) {
        const hook = this.state.hooks.find(h => h.id === hookId);
        const param = hook && hook.parameters.find(p => p.id === paramId);
        if (!param) return;

        document.getElementById('param-edit-id').value = paramId;
        document.getElementById('param-key').value = param.param_key;
        document.getElementById('param-key').disabled = true;
        document.getElementById('param-default').value = param.default_value ?? '';
        document.getElementById('param-description').value = param.description || '';
        document.getElementById('param-required').checked = param.is_required;
        document.getElementById('param-submit-btn').textContent = 'Save Changes';
        document.getElementById('param-cancel-edit-btn').classList.remove('hidden');
    }

    cancelParamEdit() {
        document.getElementById('form-add-param').reset();
        document.getElementById('param-edit-id').value = '';
        document.getElementById('param-key').disabled = false;
        document.getElementById('param-required').checked = true;
        document.getElementById('param-submit-btn').textContent = 'Add Parameter';
        document.getElementById('param-cancel-edit-btn').classList.add('hidden');
    }

    async addParameter(e) {
        e.preventDefault();
        const hookId = document.getElementById('params-modal-hook-id').value;
        const editId = document.getElementById('param-edit-id').value;
        const defaultValue = document.getElementById('param-default').value;
        const description = document.getElementById('param-description').value || null;
        const isRequired = document.getElementById('param-required').checked;
        const defaultOrNull = defaultValue === '' ? null : defaultValue;

        try {
            if (editId) {
                await this.apiFetch(`/hooks/${hookId}/parameters/${editId}`, {
                    method: 'PUT',
                    body: JSON.stringify({ description, default_value: defaultOrNull, is_required: isRequired })
                });
                this.showToast('Parameter updated', 'success');
            } else {
                await this.apiFetch(`/hooks/${hookId}/parameters`, {
                    method: 'POST',
                    body: JSON.stringify({
                        param_key: document.getElementById('param-key').value,
                        description,
                        default_value: defaultOrNull,
                        is_required: isRequired
                    })
                });
                this.showToast('Parameter added', 'success');
            }
            this.cancelParamEdit();
            await this.loadHooks();
            const hook = this.state.hooks.find(h => h.id === hookId);
            if (hook) { this.renderParamsTable(hook); this.renderParamsModalPreview(hook); }
        } catch {}
    }

    async deleteParameter(hookId, paramId) {
        const ok = await this.showConfirmModal({
            title: 'Delete Parameter',
            message: 'Remove this parameter from the hook contract?',
            confirmText: 'Delete',
            danger: true
        });
        if (!ok) return;
        try {
            await this.apiFetch(`/hooks/${hookId}/parameters/${paramId}`, { method: 'DELETE' });
            this.showToast('Parameter removed', 'success');
            this.cancelParamEdit();
            await this.loadHooks();
            const hook = this.state.hooks.find(h => h.id === hookId);
            if (hook) { this.renderParamsTable(hook); this.renderParamsModalPreview(hook); }
        } catch {}
    }

    // ───────────────────────────────────────────────────────
    // JSON Payload Extractor
    // ───────────────────────────────────────────────────────
    openJsonExtractorModal() {
        document.getElementById('json-extractor-input').value = '';
        const errorBox = document.getElementById('json-extractor-error');
        errorBox.textContent = '';
        errorBox.classList.add('hidden');
        document.getElementById('json-extractor-results').innerHTML = '';
        document.getElementById('json-extractor-modal').classList.remove('hidden');
    }

    parseJsonExtractor() {
        const raw = document.getElementById('json-extractor-input').value;
        const errorBox = document.getElementById('json-extractor-error');
        const results = document.getElementById('json-extractor-results');
        errorBox.classList.add('hidden');
        errorBox.textContent = '';
        results.innerHTML = '';

        let parsed;
        try {
            parsed = JSON.parse(raw);
        } catch (e) {
            errorBox.textContent = `Invalid JSON: ${e.message}`;
            errorBox.classList.remove('hidden');
            return;
        }
        if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
            errorBox.textContent = 'The sample payload must be a JSON object at the top level.';
            errorBox.classList.remove('hidden');
            return;
        }

        const hookId = document.getElementById('params-modal-hook-id').value;
        const hook = this.state.hooks.find(h => h.id === hookId);
        const existingKeys = new Set((hook ? hook.parameters : []).map(p => p.param_key));
        const entries = Object.entries(parsed);
        if (entries.length === 0) {
            results.innerHTML = '<p class="text-muted text-sm">The payload has no top-level keys.</p>';
            return;
        }

        results.innerHTML = `
            <table class="data-table">
                <thead><tr><th>Key</th><th>Sample Value</th><th>HOOK_PARAM_*</th><th></th></tr></thead>
                <tbody>
                    ${entries.map(([key, value]) => {
                        const flat = value === null || ['string', 'number', 'boolean'].includes(typeof value);
                        const valid = flat && executorIsValidParamKey(key);
                        const already = existingKeys.has(key);
                        const preview = flat ? String(value) : `<span class="text-muted">${Array.isArray(value) ? '[array]' : '{object}'} — pick a leaf field instead</span>`;
                        let action;
                        if (already) action = '<span class="text-muted text-sm">Already declared</span>';
                        else if (!flat) action = '<span class="text-muted text-sm">Not a flat value</span>';
                        else if (!valid) action = '<span class="text-muted text-sm" title="Must match [A-Za-z_][A-Za-z0-9_]*">Invalid key name</span>';
                        else action = `<button type="button" class="btn btn-sm btn-primary" data-action="add-extracted-param" data-param-key="${escapeHtml(key)}" data-sample-value="${escapeHtml(String(value))}">Add</button>`;
                        return `
                        <tr>
                            <td class="font-mono">${escapeHtml(key)}</td>
                            <td class="font-mono text-sm truncate">${flat ? escapeHtml(preview) : preview}</td>
                            <td class="font-mono text-sm text-muted">HOOK_PARAM_${escapeHtml(key.toUpperCase())}</td>
                            <td>${action}</td>
                        </tr>`;
                    }).join('')}
                </tbody>
            </table>
        `;
    }

    async addParameterFromExtractor(key, sampleValue) {
        const hookId = document.getElementById('params-modal-hook-id').value;
        try {
            await this.apiFetch(`/hooks/${hookId}/parameters`, {
                method: 'POST',
                body: JSON.stringify({
                    param_key: key,
                    description: null,
                    default_value: sampleValue,
                    is_required: true
                })
            });
            this.showToast(`Parameter '${key}' added`, 'success');
            await this.loadHooks();
            const hook = this.state.hooks.find(h => h.id === hookId);
            if (hook) {
                this.renderParamsTable(hook);
                this.renderParamsModalPreview(hook);
                this.parseJsonExtractor();
            }
        } catch {}
    }

    // ───────────────────────────────────────────────────────
    // Rendering — API Keys
    // ───────────────────────────────────────────────────────
    renderKeysTable() {
        const tbody = document.getElementById('apikeys-table-body');
        if (this.state.apiKeys.length === 0) {
            tbody.innerHTML = '<tr><td colspan="8" class="text-center text-muted">No API keys.</td></tr>';
        } else {
            tbody.innerHTML = this.state.apiKeys.map(k => {
                const tier = k.is_master ? 'master' : k.can_manage_keys ? 'parent' : 'daughter';
                const tierLabel = tier.toUpperCase();
                const actions = k.is_master
                    ? `
                        <button type="button" class="btn btn-sm btn-secondary" data-action="edit-key" data-key-id="${escapeHtml(k.id)}">Edit Bound IPs</button>
                        <button type="button" class="btn btn-sm btn-secondary" data-action="lineage-key" data-key-id="${escapeHtml(k.id)}" title="Show this key's parent/child lineage">Lineage</button>`
                    : `
                        <button type="button" class="btn btn-sm btn-secondary" data-action="edit-key" data-key-id="${escapeHtml(k.id)}">Edit</button>
                        <button type="button" class="btn btn-sm btn-secondary" data-action="lineage-key" data-key-id="${escapeHtml(k.id)}" title="Show this key's parent/child lineage">Lineage</button>
                        <button type="button" class="btn btn-sm btn-secondary" data-action="regenerate-key" data-key-id="${escapeHtml(k.id)}" title="Replace the X-API-Key bearer credential only">Regenerate Key</button>
                        <button type="button" class="btn btn-sm btn-secondary" data-action="regenerate-secret" data-key-id="${escapeHtml(k.id)}" title="Replace the HMAC signing secret only">Regenerate Secret</button>
                        <button type="button" class="btn btn-sm btn-danger" data-action="delete-key" data-key-id="${escapeHtml(k.id)}">Delete</button>`;
                return `
                <tr>
                    <td>${k.is_master ? '' : `<input type="checkbox" class="row-select" data-id="${escapeHtml(k.id)}" aria-label="Select API key ${escapeHtml(k.name)}">`}</td>
                    <td><strong>${escapeHtml(k.name)}</strong><div class="text-muted text-sm font-mono">${escapeHtml(k.prefix)}...</div></td>
                    <td><span class="badge badge-tier badge-tier-${tier}">${tierLabel}</span></td>
                    <td>${this.hmacModeBadge(k)}</td>
                    <td class="font-mono text-sm">${escapeHtml(k.bound_ips || '-')}</td>
                    <td class="text-sm">${k.max_concurrent_jobs}</td>
                    <td>${this.renderKeyScopes(k)}</td>
                    <td class="row-actions">
                        <div class="row-actions-group">${actions}</div>
                    </td>
                </tr>`;
            }).join('');
        }

        this.wireRowSelection({
            tbodySelector: '#apikeys-table-body', selectAllId: 'select-all-keys',
            deleteBtnId: 'delete-selected-keys', deleteBtnLabel: 'Delete Selected',
            selectedSet: this.state.selectedKeyIds,
            onDeleteSelected: () => this.batchDeleteKeys()
        });
    }

    openLineageDrawer(id) {
        const byId = new Map(this.state.apiKeys.map(k => [k.id, k]));
        const target = byId.get(id);
        if (!target) return;

        const ancestors = [];
        let cursor = target;
        while (cursor && cursor.parent_key_id) {
            const parent = byId.get(cursor.parent_key_id);
            ancestors.unshift(parent || { id: cursor.parent_key_id, name: '(not visible / deleted)', _ghost: true });
            cursor = parent;
        }
        const children = this.state.apiKeys.filter(k => k.parent_key_id === id);

        const row = (k, depth, current) => `
            <div class="lineage-row lineage-depth-${Math.min(Math.max(depth, 0), 8)}">
                ${depth > 0 ? '<span class="lineage-connector">↳</span>' : ''}
                <span class="${current ? 'lineage-current' : ''}">${escapeHtml(k.name)}</span>
                ${k.is_master ? '<span class="badge badge-scope badge-scope-master">Master</span>' : ''}
                ${k._ghost ? '<span class="text-muted text-sm">(outside your visibility)</span>' : ''}
            </div>`;

        const body = [
            ancestors.length
                ? `<h4>Ancestors</h4>${ancestors.map((k, i) => row(k, i, false)).join('')}`
                : '<p class="text-muted text-sm">No parent — minted directly by Master, or creator not visible.</p>',
            row(target, ancestors.length, true),
            children.length
                ? `<h4 class="mt-4">Direct children</h4>${children.map(k => row(k, ancestors.length + 1, false)).join('')}`
                : '<p class="text-muted text-sm mt-4">No keys created by this one.</p>'
        ].join('');

        document.getElementById('key-lineage-title').textContent = `Lineage — ${target.name}`;
        document.getElementById('key-lineage-body').innerHTML = body;
        document.getElementById('drawer-backdrop').classList.remove('hidden');
        document.getElementById('key-lineage-drawer').classList.remove('hidden');
    }

    closeLineageDrawer() {
        document.getElementById('drawer-backdrop').classList.add('hidden');
        document.getElementById('key-lineage-drawer').classList.add('hidden');
    }

    hmacModeBadge(k) {
        if (k.canonical_template) {
            return '<span class="badge badge-timeout" title="Verified against a custom canonical_template">CANONICAL_V1 (custom)</span>';
        }
        return '<span class="badge badge-scope" title="Signs method + path + timestamp + body (service default)">CANONICAL_V1</span>';
    }

    renderKeyScopes(k) {
        const scopes = [];
        if (k.is_master) scopes.push('<span class="badge badge-scope badge-scope-master">Master</span>');
        if (k.can_manage_keys) scopes.push('<span class="badge badge-scope">can_manage_keys</span>');
        if (k.can_manage_hooks) scopes.push('<span class="badge badge-scope">can_manage_hooks</span>');
        if (k.can_manage_ssh) scopes.push('<span class="badge badge-scope">can_manage_ssh</span>');

        const hookBadges = (k.hook_permissions || []).map(p => {
            const rights = [
                p.can_execute ? 'X' : '',
                p.can_manage ? 'M' : '',
                p.can_view_execution ? 'V' : ''
            ].filter(Boolean).join('') || 'none';
            return `<span class="badge badge-group" title="${escapeHtml(p.hook_name)}: ${rights}">${escapeHtml(p.hook_name)}: ${rights}
                <button type="button" class="badge-revoke" title="Revoke this hook permission" aria-label="Revoke ${escapeHtml(p.hook_name)} permission" data-action="revoke-hook-permission" data-key-id="${escapeHtml(k.id)}" data-hook-id="${escapeHtml(p.hook_id)}">&times;</button>
            </span>`;
        });

        const badges = [...scopes, ...hookBadges];
        if (badges.length === 0) return '<span class="text-muted text-sm">none</span>';
        return `<div class="scope-badges">${badges.join('')}</div>`;
    }

    updateRightsSelector() {
        const sel = document.getElementById('manage-rights-key');
        if (!sel) return;
        sel.innerHTML = '<option value="">-- Select API Key --</option>' + this.state.apiKeys
            .filter(k => !k.is_master)
            .map(k => `<option value="${escapeHtml(k.id)}">${escapeHtml(k.name)}</option>`)
            .join('');
    }

    async createApiKey(e) {
        e.preventDefault();
        const generateSigningSecret = document.getElementById('apikey-generate-signing-secret').checked;
        const payload = {
            name: document.getElementById('apikey-name').value,
            bound_ips: document.getElementById('apikey-bound-ips').value,
            max_concurrent_jobs: parseInt(document.getElementById('apikey-max-jobs').value, 10),
            generate_signing_secret: generateSigningSecret,
            canonical_template: generateSigningSecret ? (document.getElementById('apikey-canonical-template').value || null) : null
        };

        if (this.state.profile?.is_master) {
            payload.can_manage_keys = document.getElementById('apikey-can-manage-keys').checked;
            payload.can_manage_hooks = document.getElementById('apikey-can-manage-hooks').checked;
            payload.can_manage_ssh = document.getElementById('apikey-can-manage-ssh').checked;
        }

        try {
            const res = await this.apiFetch('/keys', { method: 'POST', body: JSON.stringify(payload) });
            this.resetCreateKeyModal();
            this.revealCredentials('API Key Created', res);
            this.loadKeys();
        } catch {}
    }

    resetCreateKeyModal() {
        document.getElementById('create-key-modal')?.classList.add('hidden');
        document.getElementById('form-create-apikey')?.reset();
        const maxJobs = document.getElementById('apikey-max-jobs');
        if (maxJobs) maxJobs.value = 10;
        this.applyGlobalScopeGuard();
        this.syncApiKeySigningFields();
    }

    revealCredentials(title, res) {
        const field = (label, value, isFirst) => `
            <div class="key-reveal-header${isFirst ? '' : ' mt-2'}">
                <p class="key-reveal-label">${escapeHtml(label)}</p>
                <button type="button" class="btn btn-secondary btn-sm copy-compact-btn" data-action="copy-reveal-value">Copy</button>
            </div>
            <code class="key-reveal-value">${escapeHtml(value)}</code>`;

        const rows = [];
        if (res.plaintext_key) rows.push(field('API Key (Save this now — shown only once):', res.plaintext_key, rows.length === 0));
        if (res.signing_secret) rows.push(field('Signing Secret (For HMAC-SHA256 — shown only once):', res.signing_secret, rows.length === 0));
        if (!res.plaintext_key && !res.signing_secret && res.key_id) {
            rows.push(field('Key ID:', res.key_id, true));
        }

        document.getElementById('secret-reveal-title').textContent = title;
        document.getElementById('secret-reveal-body').innerHTML = rows.join('');
        document.getElementById('secret-reveal-modal').classList.remove('hidden');
    }

    async manageKeyRights(e) {
        e.preventDefault();
        const keyId = document.getElementById('manage-rights-key').value;
        const hookId = document.getElementById('manage-rights-hook').value;
        if (!keyId || !hookId) {
            this.showToast('Please select both a target key and a hook', 'error');
            return;
        }

        const payload = {
            hook_id: hookId,
            can_execute: document.getElementById('manage-rights-execute').checked,
            can_manage: document.getElementById('manage-rights-manage').checked,
            can_view_execution: document.getElementById('manage-rights-view-execution').checked
        };

        try {
            await this.apiFetch(`/keys/${keyId}/permissions`, { method: 'POST', body: JSON.stringify(payload) });
            this.showToast('Hook rights assigned', 'success');
            this.resetManageRightsModal();
            this.loadKeys();
        } catch {}
    }

    resetManageRightsModal() {
        document.getElementById('manage-rights-modal')?.classList.add('hidden');
        document.getElementById('form-manage-rights')?.reset();
        const hookHidden = document.getElementById('manage-rights-hook');
        if (hookHidden) hookHidden.value = '';
        const hookSearch = document.getElementById('manage-rights-hook-search');
        if (hookSearch) hookSearch.value = '';
        const execBox = document.getElementById('manage-rights-execute');
        if (execBox) execBox.checked = true;
    }

    async revokeHookPermission(keyId, hookId) {
        const ok = await this.showConfirmModal({
            title: 'Revoke Permission',
            message: "Revoke this key's permission on this hook?",
            confirmText: 'Revoke',
            danger: true
        });
        if (!ok) return;
        try {
            await this.apiFetch(`/keys/${keyId}/permissions/${hookId}`, { method: 'DELETE' });
            this.showToast('Permission revoked', 'success');
            this.loadKeys();
        } catch {}
    }

    openEditKeyModal(id) {
        const k = this.state.apiKeys.find(k => k.id === id);
        if (!k) return;
        document.getElementById('edit-key-id').value = k.id;
        document.getElementById('edit-key-name').value = k.name;
        document.getElementById('edit-key-bound-ips').value = k.bound_ips || '';
        document.getElementById('edit-key-max-jobs').value = k.max_concurrent_jobs;
        document.getElementById('edit-key-hmac-mode-display').innerHTML = this.hmacModeBadge(k);
        document.getElementById('edit-key-canonical-template').value = k.canonical_template || '';
        document.getElementById('edit-key-can-manage-keys').checked = Boolean(k.can_manage_keys);
        document.getElementById('edit-key-can-manage-hooks').checked = Boolean(k.can_manage_hooks);
        document.getElementById('edit-key-can-manage-ssh').checked = Boolean(k.can_manage_ssh);

        const note = document.getElementById('edit-key-scopes-locked-note');
        if (note) {
            const isMaster = Boolean(this.state.profile?.is_master);
            note.classList.toggle('hidden', isMaster);
            if (!isMaster) {
                const held = [
                    k.can_manage_keys ? 'Manage Keys' : '',
                    k.can_manage_hooks ? 'Create Hooks' : '',
                    k.can_manage_ssh ? 'Manage SSH' : ''
                ].filter(Boolean).join(', ');
                note.textContent = k.partial
                    ? 'Global scopes are not visible for a key you only share a hook with.'
                    : `Global scopes (${held || 'none'}) are shown read-only: only the Master key may change them (R4).`;
            }
        }

        this.applyGlobalScopeGuard();
        const editingMaster = Boolean(k.is_master);
        ['edit-key-name', 'edit-key-max-jobs', 'edit-key-canonical-template'].forEach(fieldId => {
            const el = document.getElementById(fieldId);
            if (el) el.disabled = editingMaster;
        });
        if (editingMaster) {
            ['edit-key-can-manage-keys', 'edit-key-can-manage-hooks', 'edit-key-can-manage-ssh'].forEach(scopeId => {
                const input = document.getElementById(scopeId);
                if (input) input.disabled = true;
            });
            if (note) {
                note.classList.remove('hidden');
                note.textContent = 'The Master key only allows editing Bound IPs; name, limits, template, and scopes are immutable.';
            }
        }
        document.getElementById('edit-key-modal').classList.remove('hidden');
    }

    async submitEditKey(e) {
        e.preventDefault();
        const id = document.getElementById('edit-key-id').value;
        const target = (this.state.apiKeys || []).find(k => k.id === id);
        const payload = (target && target.is_master) ? {
            bound_ips: document.getElementById('edit-key-bound-ips').value
        } : {
            name: document.getElementById('edit-key-name').value,
            bound_ips: document.getElementById('edit-key-bound-ips').value,
            max_concurrent_jobs: parseInt(document.getElementById('edit-key-max-jobs').value, 10),
            canonical_template: document.getElementById('edit-key-canonical-template').value
        };

        if (!(target && target.is_master) && this.state.profile?.is_master) {
            payload.can_manage_keys = document.getElementById('edit-key-can-manage-keys').checked;
            payload.can_manage_hooks = document.getElementById('edit-key-can-manage-hooks').checked;
            payload.can_manage_ssh = document.getElementById('edit-key-can-manage-ssh').checked;
        }

        try {
            await this.apiFetch(`/keys/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
            this.showToast('Key updated', 'success');
            document.getElementById('edit-key-modal').classList.add('hidden');
            this.loadKeys();
        } catch {}
    }

    async regenerateKey(id) {
        const ok = await this.showConfirmModal({
            title: 'Regenerate Key',
            message: "Regenerate this key's bearer X-API-Key? The old one stops working immediately. Its signing secret is unaffected.",
            confirmText: 'Regenerate',
            danger: true
        });
        if (!ok) return;
        try {
            const res = await this.apiFetch(`/keys/${id}/regenerate-key`, { method: 'POST' });
            this.revealCredentials('New Bearer API Key', res);
            this.showToast('API key regenerated — signing secret unchanged', 'success');
            this.loadKeys();
        } catch {}
    }

    async regenerateSecret(id) {
        const ok = await this.showConfirmModal({
            title: 'Regenerate Secret',
            message: "Regenerate this key's signing secret? The old one stops verifying immediately. Its bearer X-API-Key is unaffected.",
            confirmText: 'Regenerate',
            danger: true
        });
        if (!ok) return;
        try {
            const res = await this.apiFetch(`/keys/${id}/regenerate-secret`, { method: 'POST' });
            this.revealCredentials('New Signing Secret', res);
            this.showToast('Signing secret regenerated — API key unchanged', 'success');
            this.loadKeys();
        } catch {}
    }

    openKeyResolutionModal(keyId, keyObj, subtree, inventory) {
        this.state.pendingKeyResolution = { keyId, inventory };
        const doomedIds = new Set(subtree.map(k => k.id));
        const byId = new Map((this.state.apiKeys || []).map(k => [k.id, k]));

        const candidates = [];
        for (const k of this.state.apiKeys || []) {
            if (!doomedIds.has(k.id)) candidates.push({ id: k.id, name: k.name, is_master: k.is_master });
        }
        if (this.state.profile && !doomedIds.has(this.state.profile.id) && !candidates.some(c => c.id === this.state.profile.id)) {
            candidates.unshift({ id: this.state.profile.id, name: this.state.profile.name, is_master: this.state.profile.is_master });
        }

        document.getElementById('key-resolution-summary').textContent =
            `Deleting "${keyObj ? keyObj.name : keyId}" affects ${subtree.length} key(s) owning ${inventory.length} resource(s). Choose whether to delete or reassign each owned resource (RBAC_MODEL.md §6).`;
        document.getElementById('key-resolution-subtree').textContent =
            `Keys in cascade: ${subtree.map(k => k.name).join(', ')}`;

        const list = document.getElementById('key-resolution-list');
        list.innerHTML = inventory.map((item, idx) => {
            const ownerName = byId.get(item.current_owner)?.name || item.current_owner;
            const selectId = `key-resolution-action-${idx}`;
            const options = [
                '<option value="delete">Delete (remove / move to trash)</option>',
                ...candidates.map(c =>
                    `<option value="reassign:${escapeHtml(c.id)}">Reassign to ${escapeHtml(c.name)}${c.is_master ? ' (Master)' : ''}</option>`
                )
            ].join('');
            return `
                <div class="resolution-row">
                    <div class="resolution-entity-meta">
                        <span class="badge badge-scope">${escapeHtml(item.type)}</span>
                        <strong>${escapeHtml(item.name)}</strong>
                        <span class="text-muted text-sm">owned by ${escapeHtml(ownerName)}</span>
                    </div>
                    <select id="${selectId}" class="input-field select-field" data-entity-id="${escapeHtml(item.id)}" aria-label="Resolution for ${escapeHtml(item.type)} ${escapeHtml(item.name)}">
                        ${options}
                    </select>
                </div>`;
        }).join('');

        document.getElementById('key-resolution-modal').classList.remove('hidden');
    }

    async submitKeyResolution(e) {
        e.preventDefault();
        const pending = this.state.pendingKeyResolution;
        if (!pending) return;
        const resolutions = {};
        document.querySelectorAll('#key-resolution-list select[data-entity-id]').forEach(sel => {
            const entityId = sel.dataset.entityId;
            const val = sel.value;
            if (val.startsWith('reassign:')) {
                resolutions[entityId] = { action: 'reassign', to: val.slice('reassign:'.length) };
            } else {
                resolutions[entityId] = { action: 'delete' };
            }
        });

        try {
            await this.apiFetch(`/keys/${pending.keyId}`, {
                method: 'DELETE',
                body: JSON.stringify({ resolutions })
            });
            document.getElementById('key-resolution-modal').classList.add('hidden');
            this.state.pendingKeyResolution = null;
            this.showToast('Key deleted and owned resources resolved', 'success');
            this.loadKeys();
            this.loadHooks();
        } catch {}
    }

    async deleteKey(id) {
        const key = this.state.apiKeys.find(k => k.id === id);
        const ok = await this.showConfirmModal({
            title: 'Delete API Key',
            message: `Delete the API key "${key ? key.name : id}"? This immediately revokes its access and cannot be undone.`,
            confirmText: 'Delete',
            danger: true
        });
        if (!ok) return;
        try {
            await this.apiFetch(`/keys/${id}`, { method: 'DELETE', suppressErrorToast: true });
            this.showToast('Key deleted', 'success');
            this.loadKeys();
        } catch (e) {
            if (e.status === 409 && e.data && Array.isArray(e.data.inventory)) {
                this.openKeyResolutionModal(id, key, e.data.subtree || [], e.data.inventory);
            } else {
                this.showToast(e.message || 'Failed to delete key', 'error');
            }
        }
    }

    async batchDeleteKeys() {
        const ids = [...this.state.selectedKeyIds];
        if (ids.length === 0) return;
        const ok = await this.showConfirmModal({
            title: 'Delete Selected API Keys',
            message: `Delete ${ids.length} selected API key${ids.length === 1 ? '' : 's'}? This immediately revokes their access.`,
            confirmText: 'Delete',
            danger: true
        });
        if (!ok) return;

        const results = await Promise.allSettled(ids.map(id => this.apiFetch(`/keys/${id}`, { method: 'DELETE' })));
        this.reportBatchResult(results, ids.length, 'key');
        this.loadKeys();
    }

    // ───────────────────────────────────────────────────────
    // SSH Infrastructure — Credentials & Targets
    // ───────────────────────────────────────────────────────
    sshAuthTypeBadge(authType) {
        return `<span class="badge badge-scope" title="${escapeHtml(authType)}">${authType === 'KEY' ? 'Private Key' : 'Password'}</span>`;
    }

    sshSecretsConfiguredLabel(c) {
        if (c.auth_type === 'KEY') {
            if (!c.has_private_key) return '<span class="text-muted text-sm">Not set</span>';
            return c.has_passphrase ? 'Private Key + Passphrase' : 'Private Key';
        }
        return c.has_password ? 'Password' : '<span class="text-muted text-sm">Not set</span>';
    }

    renderSshCredentialsTable() {
        const tbody = document.getElementById('ssh-credentials-table-body');
        if (!tbody) return;
        const creds = this.state.sshCredentials || [];
        tbody.innerHTML = creds.length === 0
            ? '<tr><td colspan="5" class="text-center text-muted">No SSH credentials defined.</td></tr>'
            : creds.map(c => `
                <tr>
                    <td>
                        <strong>${escapeHtml(c.name)}</strong>
                        ${c.is_owner ? '<span class="badge badge-scope badge-scope-master" title="You own this credential">Owner</span>' : ''}
                    </td>
                    <td>${this.sshAuthTypeBadge(c.auth_type)}</td>
                    <td class="text-sm">${this.sshSecretsConfiguredLabel(c)}</td>
                    <td class="text-sm">${escapeHtml(formatTimestamp(c.created_at))}</td>
                    <td class="row-actions">
                        <div class="row-actions-group">
                            <button type="button" class="btn btn-sm btn-secondary" data-action="edit-ssh-credential" data-cred-id="${escapeHtml(c.id)}">Edit</button>
                            <button type="button" class="btn btn-sm btn-danger" data-action="delete-ssh-credential" data-cred-id="${escapeHtml(c.id)}">Delete</button>
                        </div>
                    </td>
                </tr>
            `).join('');
    }

    populateSshCredentialSelects() {
        const creds = this.state.sshCredentials || [];
        const options = '<option value="">-- Select Credential --</option>' +
            creds.map(c => `<option value="${escapeHtml(c.id)}">${escapeHtml(c.name)}</option>`).join('');
        ['ssh-target-credential-id', 'edit-ssh-target-credential-id'].forEach(id => {
            const select = document.getElementById(id);
            if (!select) return;
            const previous = select.value;
            select.innerHTML = options;
            if (previous && creds.some(c => c.id === previous)) select.value = previous;
        });
    }

    syncSshCredentialAuthFields(prefix) {
        const select = document.getElementById(`${prefix}-auth-type`);
        if (!select) return;
        const isKey = select.value === 'KEY';
        const toggle = (suffix, visible) => {
            document.getElementById(`${prefix}-${suffix}`)?.classList.toggle('hidden', !visible);
        };
        toggle('key-group', isKey);
        toggle('passphrase-group', isKey);
        toggle('password-group', !isKey);
    }

    async createSshCredential(e) {
        e.preventDefault();
        const payload = {
            name: document.getElementById('ssh-credential-name').value,
            auth_type: document.getElementById('ssh-credential-auth-type').value,
            private_key: document.getElementById('ssh-credential-private-key').value,
            passphrase: document.getElementById('ssh-credential-passphrase').value,
            password: document.getElementById('ssh-credential-password').value
        };
        try {
            await this.apiFetch('/ssh-credentials', { method: 'POST', body: JSON.stringify(payload) });
            this.showToast('SSH credential created', 'success');
            document.getElementById('create-ssh-credential-modal')?.classList.add('hidden');
            document.getElementById('form-create-ssh-credential').reset();
            this.syncSshCredentialAuthFields('ssh-credential');
            this.loadSshCredentials();
        } catch {}
    }

    openEditSshCredentialModal(id) {
        const c = (this.state.sshCredentials || []).find(c => c.id === id);
        if (!c) return;
        document.getElementById('edit-ssh-credential-id').value = c.id;
        document.getElementById('edit-ssh-credential-name').value = c.name;
        document.getElementById('edit-ssh-credential-auth-type').value = c.auth_type;
        document.getElementById('edit-ssh-credential-private-key').value = '';
        document.getElementById('edit-ssh-credential-passphrase').value = '';
        document.getElementById('edit-ssh-credential-password').value = '';
        document.getElementById('edit-ssh-credential-key-status').textContent = c.has_private_key
            ? 'A private key is currently configured. Enter a new value to replace it.'
            : 'No private key is configured yet.';
        document.getElementById('edit-ssh-credential-password-status').textContent = c.has_password
            ? 'A password is currently configured. Enter a new value to replace it.'
            : 'No password is configured yet.';
        this.syncSshCredentialAuthFields('edit-ssh-credential');
        document.getElementById('edit-ssh-credential-modal').classList.remove('hidden');
    }

    async submitEditSshCredential(e) {
        e.preventDefault();
        const id = document.getElementById('edit-ssh-credential-id').value;
        const payload = {
            name: document.getElementById('edit-ssh-credential-name').value,
            auth_type: document.getElementById('edit-ssh-credential-auth-type').value
        };
        const privateKey = document.getElementById('edit-ssh-credential-private-key').value;
        const passphrase = document.getElementById('edit-ssh-credential-passphrase').value;
        const password = document.getElementById('edit-ssh-credential-password').value;
        if (privateKey !== '') payload.private_key = privateKey;
        if (passphrase !== '') payload.passphrase = passphrase;
        if (password !== '') payload.password = password;
        try {
            await this.apiFetch(`/ssh-credentials/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
            this.showToast('SSH credential updated', 'success');
            document.getElementById('edit-ssh-credential-modal').classList.add('hidden');
            this.loadSshCredentials();
        } catch {}
    }

    async deleteSshCredential(id) {
        const c = (this.state.sshCredentials || []).find(c => c.id === id);
        const ok = await this.showConfirmModal({
            title: 'Delete SSH Credential',
            message: `Delete the SSH credential "${c ? c.name : id}"? Refused if any SSH target still uses it.`,
            confirmText: 'Delete',
            danger: true
        });
        if (!ok) return;
        try {
            await this.apiFetch(`/ssh-credentials/${id}`, { method: 'DELETE' });
            this.showToast('SSH credential deleted', 'success');
            this.loadSshCredentials();
        } catch {}
    }

    renderSshTargetsTable() {
        const tbody = document.getElementById('ssh-targets-table-body');
        if (!tbody) return;
        const targets = this.state.sshTargets || [];
        const isMaster = Boolean(this.state.profile?.is_master);
        tbody.innerHTML = targets.length === 0
            ? '<tr><td colspan="7" class="text-center text-muted">No SSH targets defined.</td></tr>'
            : targets.map(t => {
                const canManageTarget = isMaster || Boolean(t.is_owner);
                return `
                <tr>
                    <td>
                        <strong>${escapeHtml(t.name)}</strong>
                        ${t.is_owner ? '<span class="badge badge-scope badge-scope-master" title="You own this target">Owner</span>' : ''}
                    </td>
                    <td class="font-mono text-sm">${escapeHtml(t.host)}:${t.port}</td>
                    <td class="text-sm">${escapeHtml(t.username)}</td>
                    <td class="text-sm">${escapeHtml(t.credential_name)}</td>
                    <td class="font-mono text-sm">${t.host_key_fingerprint
                        ? escapeHtml(t.host_key_fingerprint)
                        : '<span class="badge badge-timeout" title="No connection can succeed until a fingerprint is fetched and pinned">Not pinned</span>'}</td>
                    <td class="text-sm">${escapeHtml(formatTimestamp(t.created_at))}</td>
                    <td class="row-actions">
                        <div class="row-actions-group">
                            <button type="button" class="btn btn-sm btn-secondary" data-action="test-ssh-target" data-target-id="${escapeHtml(t.id)}">Test Connection</button>
                            ${canManageTarget ? `<button type="button" class="btn btn-sm btn-secondary" data-action="perms-ssh-target" data-target-id="${escapeHtml(t.id)}">Permissions</button>` : ''}
                            ${canManageTarget ? `<button type="button" class="btn btn-sm btn-secondary" data-action="edit-ssh-target" data-target-id="${escapeHtml(t.id)}">Edit</button>` : ''}
                            ${canManageTarget ? `<button type="button" class="btn btn-sm btn-danger" data-action="delete-ssh-target" data-target-id="${escapeHtml(t.id)}">Delete</button>` : ''}
                        </div>
                    </td>
                </tr>`;
            }).join('');
    }

    async fetchSshFingerprint(prefix) {
        const host = document.getElementById(`${prefix}-host`).value.trim();
        if (!host) {
            this.showToast('Enter a host before fetching its fingerprint', 'error');
            return;
        }
        const portRaw = document.getElementById(`${prefix}-port`).value;
        const port = portRaw ? parseInt(portRaw, 10) : undefined;
        const btn = document.getElementById(`${prefix}-fetch-fingerprint-btn`);
        btn.disabled = true;
        try {
            const res = await this.apiFetch('/ssh-targets/fetch-fingerprint', {
                method: 'POST',
                body: JSON.stringify({ host, port })
            });
            if (res.success) {
                document.getElementById(`${prefix}-fingerprint`).value = res.fingerprint;
                this.showToast(`Fetched ${res.fingerprint} — verify this out of band before saving`, 'success');
            } else {
                this.showToast(res.message || 'Could not fetch a host key fingerprint', 'error');
            }
        } catch {
        } finally {
            btn.disabled = false;
        }
    }

    async createSshTarget(e) {
        e.preventDefault();
        const fingerprint = document.getElementById('ssh-target-fingerprint').value.trim();
        const portValue = parseInt(document.getElementById('ssh-target-port').value, 10);
        const payload = {
            name: document.getElementById('ssh-target-name').value,
            host: document.getElementById('ssh-target-host').value,
            port: Number.isNaN(portValue) ? undefined : portValue,
            username: document.getElementById('ssh-target-username').value,
            credential_id: document.getElementById('ssh-target-credential-id').value,
            host_key_fingerprint: fingerprint || null
        };
        if (!payload.credential_id) {
            this.showToast('Select a credential for this target', 'error');
            return;
        }
        try {
            await this.apiFetch('/ssh-targets', { method: 'POST', body: JSON.stringify(payload) });
            this.showToast('SSH target created', 'success');
            document.getElementById('create-ssh-target-modal')?.classList.add('hidden');
            document.getElementById('form-create-ssh-target').reset();
            document.getElementById('ssh-target-port').value = 22;
            this.loadSshTargets();
        } catch {}
    }

    openEditSshTargetModal(id) {
        const t = (this.state.sshTargets || []).find(t => t.id === id);
        if (!t) return;
        document.getElementById('edit-ssh-target-id').value = t.id;
        document.getElementById('edit-ssh-target-name').value = t.name;
        document.getElementById('edit-ssh-target-host').value = t.host;
        document.getElementById('edit-ssh-target-port').value = t.port;
        document.getElementById('edit-ssh-target-username').value = t.username;
        this.populateSshCredentialSelects();
        document.getElementById('edit-ssh-target-credential-id').value = t.credential_id;
        document.getElementById('edit-ssh-target-fingerprint').value = t.host_key_fingerprint || '';
        document.getElementById('edit-ssh-target-modal').classList.remove('hidden');
    }

    async submitEditSshTarget(e) {
        e.preventDefault();
        const id = document.getElementById('edit-ssh-target-id').value;
        const payload = {
            name: document.getElementById('edit-ssh-target-name').value,
            host: document.getElementById('edit-ssh-target-host').value,
            port: parseInt(document.getElementById('edit-ssh-target-port').value, 10),
            username: document.getElementById('edit-ssh-target-username').value,
            credential_id: document.getElementById('edit-ssh-target-credential-id').value,
            host_key_fingerprint: document.getElementById('edit-ssh-target-fingerprint').value.trim()
        };
        try {
            await this.apiFetch(`/ssh-targets/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
            this.showToast('SSH target updated', 'success');
            document.getElementById('edit-ssh-target-modal').classList.add('hidden');
            this.loadSshTargets();
        } catch {}
    }

    async deleteSshTarget(id) {
        const t = (this.state.sshTargets || []).find(t => t.id === id);
        const ok = await this.showConfirmModal({
            title: 'Delete SSH Target',
            message: `Delete the SSH target "${t ? t.name : id}"? Any referencing hooks will be deactivated until assigned a new target or local mode.`,
            confirmText: 'Delete',
            danger: true
        });
        if (!ok) return;
        try {
            await this.apiFetch(`/ssh-targets/${id}`, { method: 'DELETE' });
            this.showToast('SSH target deleted', 'success');
            this.loadSshTargets();
            this.loadHooks();
        } catch {}
    }

    async testSshTargetConnection(id) {
        try {
            const res = await this.apiFetch(`/ssh-targets/${id}/test-connection`, { method: 'POST' });
            this.showToast(res.message, res.success ? 'success' : 'error');
        } catch {}
    }

    async openTargetPermissionsModal(targetId) {
        const target = (this.state.sshTargets || []).find(t => t.id === targetId);
        if (!target) return;
        document.getElementById('target-permissions-target-id').value = targetId;
        document.getElementById('target-permissions-target-name').textContent = `Target: ${target.name} (${target.host}:${target.port})`;

        const keySelect = document.getElementById('target-permission-api-key');
        const canListKeys = Boolean(this.state.profile?.is_master || this.state.profile?.can_manage_keys);
        if (keySelect) {
            if (canListKeys) {
                if (!this.state.apiKeys || this.state.apiKeys.length === 0) await this.loadKeys();
                const keys = (this.state.apiKeys || []).filter(k => !k.is_master);
                keySelect.innerHTML = '<option value="">-- Select API Key --</option>' +
                    keys.map(k => `<option value="${escapeHtml(k.id)}">${escapeHtml(k.name)}</option>`).join('');
                keySelect.disabled = false;
            } else {
                keySelect.innerHTML = '<option value="">-- Requires can_manage_keys to list keys --</option>';
                keySelect.disabled = true;
            }
        }

        await this.loadTargetPermissions(targetId);
        document.getElementById('target-permissions-modal').classList.remove('hidden');
    }

    async loadTargetPermissions(targetId) {
        const tbody = document.getElementById('target-permissions-table-body');
        if (!tbody) return;
        try {
            const perms = await this.apiFetch(`/ssh-targets/${targetId}/permissions`);
            if (!perms || perms.length === 0) {
                tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">No permissions granted yet.</td></tr>';
                return;
            }
            tbody.innerHTML = perms.map(p => `
                <tr>
                    <td><strong>${escapeHtml(p.api_key_name || p.api_key_id)}</strong></td>
                    <td><span class="badge badge-scope">Use in Hook</span></td>
                    <td class="text-sm">${escapeHtml(formatTimestamp(p.created_at))}</td>
                    <td>
                        <button type="button" class="btn btn-sm btn-danger" data-action="revoke-target-permission" data-target-id="${escapeHtml(targetId)}" data-key-id="${escapeHtml(p.api_key_id)}">Revoke</button>
                    </td>
                </tr>
            `).join('');
        } catch {
            tbody.innerHTML = '<tr><td colspan="4" class="text-center text-danger">Failed to load permissions.</td></tr>';
        }
    }

    async grantTargetPermission(e) {
        e.preventDefault();
        const targetId = document.getElementById('target-permissions-target-id').value;
        const apiKeyId = document.getElementById('target-permission-api-key').value;
        if (!apiKeyId) {
            this.showToast('Select an API key to grant permission', 'error');
            return;
        }
        try {
            await this.apiFetch(`/ssh-targets/${targetId}/permissions`, {
                method: 'POST',
                body: JSON.stringify({ api_key_id: apiKeyId, can_use_in_hook: true })
            });
            this.showToast('Permission granted', 'success');
            document.getElementById('form-grant-target-permission').reset();
            await this.loadTargetPermissions(targetId);
        } catch {}
    }

    async revokeTargetPermission(targetId, apiKeyId) {
        const ok = await this.showConfirmModal({
            title: 'Revoke SSH Target Permission',
            message: 'Revoke hook usage permission for this API key on this target?',
            confirmText: 'Revoke',
            danger: true
        });
        if (!ok) return;
        try {
            await this.apiFetch(`/ssh-targets/${targetId}/permissions/${apiKeyId}`, { method: 'DELETE' });
            this.showToast('Permission revoked', 'success');
            await this.loadTargetPermissions(targetId);
        } catch {}
    }

    // ───────────────────────────────────────────────────────
    // Rendering — Settings & Audit
    // ───────────────────────────────────────────────────────
    renderSettings() {
        const s = this.state.settings;
        if (!s) return;
        const item = (key, value) =>
            `<div class="kv-item"><span class="kv-key">${escapeHtml(key)}</span><span class="kv-value">${value}</span></div>`;

        document.getElementById('settings-grid').innerHTML = [
            item('Passthrough env vars', s.allowed_env_vars.length
                ? `<span class="font-mono text-sm">${escapeHtml(s.allowed_env_vars.join(', '))}</span>`
                : '<span class="text-muted">(none — full isolation)</span>'),
            item('Script roots', s.allowed_script_roots.length
                ? `<span class="font-mono text-sm">${escapeHtml(s.allowed_script_roots.join(', '))}</span>`
                : '<span class="text-muted">(unrestricted — any absolute path)</span>'),
            item('Trusted proxies', (s.trusted_proxies || []).length
                ? `<span class="font-mono text-sm">${escapeHtml(s.trusted_proxies.join(', '))}</span>`
                : '<span class="text-muted">(none — forwarding headers ignored, TCP peer is authoritative)</span>'),
            item('Log retention', s.log_retention_days > 0 ? `${s.log_retention_days} days` : 'disabled (kept forever)'),
            item('Deleted hook retention', s.deleted_hook_retention_days > 0 ? `${s.deleted_hook_retention_days} days` : 'disabled (kept forever)'),
            item('Retention sweep', `every ${s.retention_sweep_seconds}s`),
            item('Max captured output', `${Math.round(s.max_output_bytes / 1024)} KiB per stream`),
            item('Signature window', `±${s.signature_max_age_seconds}s (anti-replay)`),
            item('Signed requests', s.require_signed_requests
                ? '<span class="badge badge-success">required</span>'
                : '<span class="text-muted">optional</span>'),
            item('Signing secrets at rest', s.signing_secrets_encrypted
                ? '<span class="badge badge-success">encrypted</span>'
                : '<span class="badge badge-timeout">unencrypted</span>'),
            item('Hooks defined', s.hook_count),
            item('API keys', s.api_key_count),
            item('Executions stored', s.execution_count)
        ].join('');
    }

    async purgeExecutions(e) {
        e.preventDefault();
        const raw = document.getElementById('purge-days').value;
        const days = raw === '' ? null : parseInt(raw, 10);
        const ok = await this.showConfirmModal({
            title: 'Purge Execution History',
            message: days === null
                ? 'Delete every execution older than the configured retention window?'
                : `Delete every execution older than ${days} day${days === 1 ? '' : 's'}?`,
            confirmText: 'Purge',
            danger: true
        });
        if (!ok) return;

        try {
            const params = days === null ? '' : `?older_than_days=${days}`;
            const res = await this.apiFetch(`/executions${params}`, { method: 'DELETE' });
            this.showToast(`Purged ${res.purged} execution record(s)`, 'success');
            this.loadSettings();
            this.loadExecutions();
        } catch {}
    }

    renderAuditLogsTable() {
        const tbody = document.getElementById('audit-logs-table-body');
        const rows = this.auditCache.currentPageItems;
        if (rows.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">No audit log entries.</td></tr>';
            return;
        }

        tbody.innerHTML = rows.map(log => `
            <tr>
                <td class="text-sm">${escapeHtml(formatTimestamp(log.timestamp))}</td>
                <td class="text-sm">${escapeHtml(log.api_key_name)} <span class="text-muted text-sm">(${escapeHtml(log.api_key_prefix)}...)</span></td>
                <td class="font-mono text-sm">${escapeHtml(log.client_ip)}</td>
                <td><span class="badge ${getActionBadgeClass(log.action)}">${escapeHtml(log.action)}</span></td>
                <td class="text-sm">${escapeHtml(log.target_resource || '-')}</td>
                <td class="text-sm">${escapeHtml(log.details || '-')}</td>
            </tr>
        `).join('');
    }

    updateAuditPaginationUI() {
        document.getElementById('audit-btn-prev').disabled = !this.auditCache.hasPrevPage;
        document.getElementById('audit-btn-next').disabled = !this.auditCache.hasNextPage;
        document.getElementById('audit-page-indicator').textContent = `Page ${this.auditCache.currentPage}`;
    }

    // ───────────────────────────────────────────────────────
    // Event Binding
    // ───────────────────────────────────────────────────────
    bindEvents() {
        document.getElementById('login-api-base').value =
            localStorage.getItem('simply_hook_executor_api_base') || '';

        document.getElementById('login-form').addEventListener('submit', (e) => {
            e.preventDefault();
            this.setApiBaseOverride(document.getElementById('login-api-base').value);
            this.login(
                document.getElementById('login-key').value.trim(),
                document.getElementById('login-signing-secret').value.trim()
            );
        });

        document.getElementById('logout-btn').addEventListener('click', () => this.logout());
        document.getElementById('refresh-btn').addEventListener('click', () => this.loadInitialData());

        const tabButtons = [...document.querySelectorAll('.tab-btn')];
        tabButtons.forEach(btn => {
            btn.addEventListener('click', (e) => this.activateTab(e.currentTarget));
            btn.addEventListener('keydown', (e) => {
                if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
                const visible = tabButtons.filter(b => !b.classList.contains('hidden'));
                const idx = visible.indexOf(e.currentTarget);
                if (idx === -1) return;
                e.preventDefault();
                const next = visible[(idx + (e.key === 'ArrowRight' ? 1 : -1) + visible.length) % visible.length];
                next.focus();
                this.activateTab(next);
            });
        });

        window.addEventListener('scroll', () => {
            document.getElementById('top-bar')?.classList.toggle('stuck', window.scrollY > 4);
        }, { passive: true });

        const bindEnterSearch = (ids, loader) => {
            ids.forEach(id => {
                document.getElementById(id)?.addEventListener('keydown', (e) => {
                    if (e.key === 'Enter') {
                        e.preventDefault();
                        loader();
                    }
                });
            });
        };

        // Shared modal close helper (supports cancel/× buttons and backdrop clicks).
        const modalCloseHandlers = new Map();
        const wireModal = (modalId, closeControlIds, onClose) => {
            const modal = document.getElementById(modalId);
            if (!modal) return;
            const close = () => {
                modal.classList.add('hidden');
                if (onClose) onClose();
            };
            modalCloseHandlers.set(modalId, close);
            closeControlIds.forEach(cid => document.getElementById(cid)?.addEventListener('click', close));
            modal.addEventListener('click', (e) => { if (e.target === modal) close(); });
        };

        // Execution filters & pagination
        document.getElementById('exec-search-btn').addEventListener('click', () => this.loadExecutions());
        document.getElementById('exec-status-filter').addEventListener('change', () => this.loadExecutions());
        document.getElementById('exec-hook-filter').addEventListener('keydown', (e) => {
            if (e.key === 'Enter' && this.execHookFilterCombobox.menu.classList.contains('hidden')) {
                e.preventDefault();
                this.loadExecutions();
            }
        });
        bindEnterSearch(['exec-key-filter'], () => this.loadExecutions());
        document.getElementById('exec-since-filter').addEventListener('change', () => this.loadExecutions());
        document.getElementById('exec-until-filter').addEventListener('change', () => this.loadExecutions());
        document.getElementById('exec-clear-filters-btn').addEventListener('click', () => this.clearExecutionFilters());

        document.getElementById('exec-btn-jump-back').addEventListener('click', () => this.gotoExecPage(c => c.jumpPages(-5)));
        document.getElementById('exec-btn-prev').addEventListener('click', () => this.gotoExecPage(c => c.prevPage()));
        document.getElementById('exec-btn-next').addEventListener('click', () => this.gotoExecPage(c => c.nextPage()));
        document.getElementById('exec-btn-jump-forward').addEventListener('click', () => this.gotoExecPage(c => c.jumpPages(5)));
        document.getElementById('exec-page-size').addEventListener('change', (e) =>
            this.gotoExecPage(c => c.setPageSize(parseInt(e.target.value, 10))));

        const execPageInput = document.getElementById('exec-page-input');
        const jumpToTypedExecPage = () => {
            const wanted = parseInt(execPageInput.value, 10);
            if (Number.isNaN(wanted) || wanted === this.execCache.currentPage) return;
            this.gotoExecPage(c => c.goToPage(wanted));
        };
        execPageInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') { e.preventDefault(); jumpToTypedExecPage(); }
        });
        execPageInput.addEventListener('blur', jumpToTypedExecPage);

        // Hooks & Runner
        document.getElementById('btn-open-create-hook-modal').addEventListener('click', () => this.openEditHookModal(null));
        document.getElementById('form-edit-hook').addEventListener('submit', (e) => this.submitHookConfig(e));
        document.getElementById('hooks-show-deleted').addEventListener('change', () => this.loadHooks());
        document.getElementById('hooks-name-filter').addEventListener('input', () => this.renderHooksTable());
        document.getElementById('edit-hook-auth-mode').addEventListener('change', () => this.syncHookAuthFields('edit-hook'));
        document.getElementById('edit-hook-execution-type').addEventListener('change', () => this.syncHookExecutionFields());
        ['edit-hook-script-path', 'edit-hook-run-as-user', 'edit-hook-sample-payload', 'edit-hook-args-template'].forEach(id => {
            document.getElementById(id).addEventListener('input', () =>
                this.renderCommandPreview('edit-hook', 'edit-hook-command-preview', document.getElementById('edit-hook-id').value || null));
        });

        document.getElementById('run-hook-modal-execute-btn').addEventListener('click', (e) => this.executeHook(e));
        document.getElementById('run-hook-modal-test-btn').addEventListener('click', () => this.testHook());

        // Drawers
        document.getElementById('edit-hook-auth-help-btn').addEventListener('click', () => this.openAuthHelpDrawer());
        document.getElementById('auth-help-close').addEventListener('click', () => this.closeAuthHelpDrawer());
        document.getElementById('key-lineage-close').addEventListener('click', () => this.closeLineageDrawer());
        document.getElementById('drawer-backdrop').addEventListener('click', () => {
            this.closeAuthHelpDrawer();
            this.closeLineageDrawer();
        });

        // Modals (Escape order closes drawers first, then topmost visible modal)
        wireModal('execution-modal', ['execution-modal-close', 'execution-modal-close-x']);
        wireModal('params-modal', ['params-modal-close', 'params-modal-close-x']);
        wireModal('json-extractor-modal', ['json-extractor-close-x']);
        wireModal('edit-hook-modal', ['edit-hook-cancel', 'edit-hook-close-x']);
        wireModal('run-hook-modal', ['run-hook-modal-close', 'run-hook-modal-close-x']);
        wireModal('create-key-modal', ['btn-cancel-create-key', 'create-key-close-x'], () => this.resetCreateKeyModal());
        wireModal('edit-key-modal', ['edit-key-cancel', 'edit-key-close-x']);
        wireModal('manage-rights-modal', ['btn-cancel-manage-rights', 'manage-rights-close-x'], () => this.resetManageRightsModal());
        wireModal('key-resolution-modal', ['key-resolution-cancel', 'key-resolution-close-x'], () => {
            this.state.pendingKeyResolution = null;
        });
        wireModal('secret-reveal-modal', ['secret-reveal-close']);
        wireModal('create-ssh-credential-modal', ['btn-cancel-create-ssh-credential', 'create-ssh-credential-close-x'], () => {
            document.getElementById('form-create-ssh-credential')?.reset();
            this.syncSshCredentialAuthFields('ssh-credential');
        });
        wireModal('edit-ssh-credential-modal', ['edit-ssh-credential-cancel', 'edit-ssh-credential-close-x']);
        wireModal('create-ssh-target-modal', ['btn-cancel-create-ssh-target', 'create-ssh-target-close-x'], () => {
            document.getElementById('form-create-ssh-target')?.reset();
            const portInput = document.getElementById('ssh-target-port');
            if (portInput) portInput.value = 22;
        });
        wireModal('edit-ssh-target-modal', ['edit-ssh-target-cancel', 'edit-ssh-target-close-x']);
        wireModal('target-permissions-modal', ['target-permissions-modal-close']);

        const escapeOrder = [
            'key-resolution-modal', 'secret-reveal-modal', 'json-extractor-modal', 'run-hook-modal',
            'edit-hook-modal', 'params-modal', 'execution-modal', 'create-key-modal', 'edit-key-modal',
            'manage-rights-modal', 'create-ssh-credential-modal', 'edit-ssh-credential-modal',
            'create-ssh-target-modal', 'edit-ssh-target-modal', 'target-permissions-modal'
        ];
        document.addEventListener('keydown', (e) => {
            if (e.key !== 'Escape') return;
            if (!document.getElementById('auth-help-drawer').classList.contains('hidden')) {
                this.closeAuthHelpDrawer();
                return;
            }
            if (!document.getElementById('key-lineage-drawer').classList.contains('hidden')) {
                this.closeLineageDrawer();
                return;
            }
            if (!document.getElementById('confirm-modal').classList.contains('hidden')) return;
            for (const modalId of escapeOrder) {
                const modal = document.getElementById(modalId);
                if (modal && !modal.classList.contains('hidden')) {
                    modalCloseHandlers.get(modalId)?.();
                    return;
                }
            }
        });

        // Parameters & JSON extractor
        document.getElementById('form-add-param').addEventListener('submit', (e) => this.addParameter(e));
        document.getElementById('param-cancel-edit-btn').addEventListener('click', () => this.cancelParamEdit());
        document.getElementById('btn-open-json-extractor').addEventListener('click', () => this.openJsonExtractorModal());
        document.getElementById('json-extractor-parse-btn').addEventListener('click', () => this.parseJsonExtractor());

        // Keys & Permissions
        document.getElementById('btn-open-create-key')?.addEventListener('click', () => {
            document.getElementById('create-key-modal')?.classList.remove('hidden');
            document.getElementById('apikey-name')?.focus();
        });
        document.getElementById('form-create-apikey').addEventListener('submit', (e) => this.createApiKey(e));
        document.getElementById('apikey-can-manage-keys').addEventListener('change', () => this.syncApiKeySigningFields());
        document.getElementById('apikey-generate-signing-secret').addEventListener('change', () => this.syncApiKeySigningFields());
        this.syncApiKeySigningFields();

        document.getElementById('btn-open-manage-rights')?.addEventListener('click', () => {
            document.getElementById('manage-rights-modal')?.classList.remove('hidden');
            document.getElementById('manage-rights-key')?.focus();
        });
        document.getElementById('form-manage-rights').addEventListener('submit', (e) => this.manageKeyRights(e));
        document.getElementById('form-edit-key').addEventListener('submit', (e) => this.submitEditKey(e));
        document.getElementById('form-key-resolution').addEventListener('submit', (e) => this.submitKeyResolution(e));

        // SSH Infrastructure
        document.getElementById('btn-open-create-ssh-credential')?.addEventListener('click', () => {
            this.syncSshCredentialAuthFields('ssh-credential');
            document.getElementById('create-ssh-credential-modal')?.classList.remove('hidden');
            document.getElementById('ssh-credential-name')?.focus();
        });
        document.getElementById('form-create-ssh-credential').addEventListener('submit', (e) => this.createSshCredential(e));
        document.getElementById('ssh-credential-auth-type').addEventListener('change', () => this.syncSshCredentialAuthFields('ssh-credential'));
        this.syncSshCredentialAuthFields('ssh-credential');
        document.getElementById('form-edit-ssh-credential').addEventListener('submit', (e) => this.submitEditSshCredential(e));
        document.getElementById('edit-ssh-credential-auth-type').addEventListener('change', () => this.syncSshCredentialAuthFields('edit-ssh-credential'));

        document.getElementById('btn-open-create-ssh-target')?.addEventListener('click', () => {
            this.populateSshCredentialSelects();
            document.getElementById('create-ssh-target-modal')?.classList.remove('hidden');
            document.getElementById('ssh-target-name')?.focus();
        });
        document.getElementById('form-create-ssh-target').addEventListener('submit', (e) => this.createSshTarget(e));
        document.getElementById('ssh-target-fetch-fingerprint-btn').addEventListener('click', () => this.fetchSshFingerprint('ssh-target'));
        document.getElementById('form-edit-ssh-target').addEventListener('submit', (e) => this.submitEditSshTarget(e));
        document.getElementById('edit-ssh-target-fetch-fingerprint-btn').addEventListener('click', () => this.fetchSshFingerprint('edit-ssh-target'));
        document.getElementById('form-grant-target-permission').addEventListener('submit', (e) => this.grantTargetPermission(e));

        // Settings & Audit
        document.getElementById('form-purge').addEventListener('submit', (e) => this.purgeExecutions(e));
        document.getElementById('btn-purge-hooks').addEventListener('click', () => this.purgeDeletedHooksNow());
        document.getElementById('audit-search-btn').addEventListener('click', () => this.loadAuditLogs());
        document.getElementById('audit-clear-filters-btn').addEventListener('click', () => this.clearAuditFilters());
        document.getElementById('audit-since-filter').addEventListener('change', () => this.loadAuditLogs());
        document.getElementById('audit-until-filter').addEventListener('change', () => this.loadAuditLogs());
        bindEnterSearch(['audit-action-filter', 'audit-ip-filter', 'audit-key-filter'], () => this.loadAuditLogs());

        const stepAuditPage = async (fn) => {
            if (this._auditPaginationBusy) return;
            this._auditPaginationBusy = true;
            try {
                await fn();
                this.renderAuditLogsTable();
            } catch {
            } finally {
                this.updateAuditPaginationUI();
                this._auditPaginationBusy = false;
            }
        };
        document.getElementById('audit-btn-prev').addEventListener('click', () => stepAuditPage(() => this.auditCache.prevPage()));
        document.getElementById('audit-btn-next').addEventListener('click', () => stepAuditPage(() => this.auditCache.nextPage()));

        // Delegated action handlers
        const delegateAction = (containerId, handler) => {
            document.getElementById(containerId)?.addEventListener('click', (e) => {
                const btn = e.target.closest('button[data-action]');
                if (!btn || btn.disabled) return;
                handler(btn);
            });
        };

        delegateAction('executions-table-body', (btn) => {
            if (btn.dataset.action === 'open-execution') this.openExecutionModal(btn.dataset.executionId);
            else if (btn.dataset.action === 'delete-execution') this.deleteExecution(btn.dataset.executionId);
        });
        delegateAction('hooks-table-body', (btn) => {
            const hookId = btn.dataset.hookId;
            switch (btn.dataset.action) {
                case 'restore-hook': this.restoreHook(hookId); break;
                case 'purge-hook': this.hardDeleteHook(hookId); break;
                case 'copy-hook-url': this.copyHookWebhookUrl(hookId); break;
                case 'run-hook': this.openRunHookModal(hookId); break;
                case 'logs-hook': this.showHookLogs(hookId); break;
                case 'params-hook': this.openParamsModal(hookId); break;
                case 'edit-hook': this.openEditHookModal(hookId); break;
                case 'delete-hook': this.deleteHook(hookId); break;
            }
        });
        delegateAction('params-table-body', (btn) => {
            if (btn.dataset.action === 'edit-param') this.editParameter(btn.dataset.hookId, btn.dataset.paramId);
            else if (btn.dataset.action === 'delete-param') this.deleteParameter(btn.dataset.hookId, btn.dataset.paramId);
        });
        delegateAction('json-extractor-results', (btn) => {
            if (btn.dataset.action === 'add-extracted-param') {
                this.addParameterFromExtractor(btn.dataset.paramKey, btn.dataset.sampleValue);
            }
        });
        const handleKeyRowOrBadgeAction = (btn) => {
            const keyId = btn.dataset.keyId;
            switch (btn.dataset.action) {
                case 'edit-key': this.openEditKeyModal(keyId); break;
                case 'lineage-key': this.openLineageDrawer(keyId); break;
                case 'regenerate-key': this.regenerateKey(keyId); break;
                case 'regenerate-secret': this.regenerateSecret(keyId); break;
                case 'delete-key': this.deleteKey(keyId); break;
                case 'revoke-hook-permission': this.revokeHookPermission(keyId, btn.dataset.hookId); break;
            }
        };
        delegateAction('apikeys-table-body', handleKeyRowOrBadgeAction);
        delegateAction('key-lineage-body', handleKeyRowOrBadgeAction);
        delegateAction('secret-reveal-body', async (btn) => {
            if (btn.dataset.action !== 'copy-reveal-value') return;
            const codeEl = btn.closest('.key-reveal-header')?.nextElementSibling;
            const value = codeEl?.textContent || '';
            if (!value) return;
            try {
                await this.copyToClipboard(value);
                const orig = btn.dataset.originalLabel || btn.textContent;
                btn.dataset.originalLabel = orig;
                btn.textContent = 'Copied!';
                setTimeout(() => { btn.textContent = orig; }, 1500);
            } catch {
                if (codeEl) {
                    const range = document.createRange();
                    range.selectNodeContents(codeEl);
                    const sel = window.getSelection();
                    sel.removeAllRanges();
                    sel.addRange(range);
                }
                this.showToast('Clipboard unavailable — value selected, press Ctrl+C', 'error');
            }
        });
        delegateAction('ssh-credentials-table-body', (btn) => {
            if (btn.dataset.action === 'edit-ssh-credential') this.openEditSshCredentialModal(btn.dataset.credId);
            else if (btn.dataset.action === 'delete-ssh-credential') this.deleteSshCredential(btn.dataset.credId);
        });
        delegateAction('ssh-targets-table-body', (btn) => {
            const targetId = btn.dataset.targetId;
            switch (btn.dataset.action) {
                case 'test-ssh-target': this.testSshTargetConnection(targetId); break;
                case 'perms-ssh-target': this.openTargetPermissionsModal(targetId); break;
                case 'edit-ssh-target': this.openEditSshTargetModal(targetId); break;
                case 'delete-ssh-target': this.deleteSshTarget(targetId); break;
            }
        });
        delegateAction('target-permissions-table-body', (btn) => {
            if (btn.dataset.action === 'revoke-target-permission') {
                this.revokeTargetPermission(btn.dataset.targetId, btn.dataset.keyId);
            }
        });
    }
}

// Utils
function escapeHtml(unsafe) {
    if (unsafe === null || unsafe === undefined) return '';
    return unsafe
        .toString()
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

function formatDuration(ms) {
    if (typeof ms !== 'number') return '–';
    if (ms < 1000) return `${ms} ms`;
    return `${(ms / 1000).toFixed(2)} s`;
}

function formatTimestamp(ts) {
    if (!ts) return '–';
    const iso = /(Z|[+-]\d{2}:\d{2})$/.test(ts) ? ts : `${ts}Z`;
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleString();
}

function executorIsValidParamKey(key) {
    return /^[A-Za-z_][A-Za-z0-9_]*$/.test(key);
}

function getActionBadgeClass(action) {
    if (!action) return 'badge-scope';
    const act = String(action).toUpperCase();
    if (/CREATE|ADD|INSERT|REGISTER/.test(act)) return 'badge-action-create badge-success';
    if (/DELETE|DESTROY|REVOKE|REMOVE|PURGE/.test(act)) return 'badge-action-delete badge-danger';
    if (/UPDATE|EDIT|MODIFY|SET|ROTATE|RESTORE|LOCK|UNLOCK|GRANT/.test(act)) return 'badge-action-update badge-warning';
    if (/EXECUTE|TRIGGER|DEPLOY|GENERATE|RELOAD|REFETCH|RUN|TEST|DISPATCH/.test(act)) return 'badge-action-execute badge-info badge-highlight';
    if (/AUTH|LOGIN|SIGNIN|SIGNOUT|TOKEN/.test(act)) return 'badge-action-auth';
    return 'badge-scope';
}

window.addEventListener('DOMContentLoaded', () => {
    window.app = new HookExecutorClient();
});
