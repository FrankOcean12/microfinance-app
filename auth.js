/**
 * MicroFinance Auth Library
 * Provides: password hashing (PBKDF2), session management, validation
 */

const Auth = (() => {

    // ─── Crypto helpers ──────────────────────────────────────────────────────
    const SALT_LEN = 16;  // bytes
    const ITER = 150000;
    const KEY_LEN = 32;  // bytes
    const ALGO = 'SHA-256';
    const SESSION_TTL = 8 * 60 * 60 * 1000; // 8 hours in ms

    function bytesToHex(buf) {
        return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
    }
    function hexToBytes(hex) {
        const bytes = new Uint8Array(hex.length / 2);
        for (let i = 0; i < hex.length; i += 2) bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
        return bytes;
    }
    function randomHex(len) {
        const buf = new Uint8Array(len);
        crypto.getRandomValues(buf);
        return bytesToHex(buf);
    }

    async function hashPassword(password) {
        const salt = randomHex(SALT_LEN);
        const saltBuf = hexToBytes(salt);
        const keyMat = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
        const derived = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: saltBuf, iterations: ITER, hash: ALGO }, keyMat, KEY_LEN * 8);
        return `${salt}:${ITER}:${bytesToHex(derived)}`;
    }

    async function verifyPassword(password, stored) {
        const [saltHex, iters, hashHex] = stored.split(':');
        const saltBuf = hexToBytes(saltHex);
        const keyMat = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
        const derived = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: saltBuf, iterations: Number(iters), hash: ALGO }, keyMat, KEY_LEN * 8);
        const newHash = bytesToHex(derived);
        // Constant-time comparison
        if (newHash.length !== hashHex.length) return false;
        let diff = 0;
        for (let i = 0; i < newHash.length; i++) diff |= newHash.charCodeAt(i) ^ hashHex.charCodeAt(i);
        return diff === 0;
    }

    // ─── Storage helpers ─────────────────────────────────────────────────────
    const DB_KEY = 'mf_users';
    const SESSION_KEY = 'mf_session';
    const TENANTS_KEY = 'mf_tenants';
    const CLIENTS_KEY = 'mf_clients';

    function getUsers() { return JSON.parse(localStorage.getItem(DB_KEY) || '[]'); }
    function saveUsers(u) { localStorage.setItem(DB_KEY, JSON.stringify(u)); }
    function getTenants() { return JSON.parse(localStorage.getItem(TENANTS_KEY) || '[]'); }
    function saveTenants(t) { localStorage.setItem(TENANTS_KEY, JSON.stringify(t)); }
    function getClients() { return JSON.parse(localStorage.getItem(CLIENTS_KEY) || '[]'); }
    function saveClients(c) { localStorage.setItem(CLIENTS_KEY, JSON.stringify(c)); }

    // ─── Session management ──────────────────────────────────────────────────
    function setSession(user) {
        const session = {
            token: randomHex(32),
            userId: user.id,
            role: user.role,
            username: user.username,
            name: user.name || user.username,
            tenantId: user.tenantId || null,
            createdAt: Date.now(),
            expiresAt: Date.now() + SESSION_TTL
        };
        sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
        return session;
    }

    function getSession() {
        const raw = sessionStorage.getItem(SESSION_KEY);
        if (!raw) return null;
        const s = JSON.parse(raw);
        if (Date.now() > s.expiresAt) { clearSession(); return null; }
        return s;
    }

    function clearSession() {
        sessionStorage.removeItem(SESSION_KEY);
    }

    function requireAuth(allowedRoles = []) {
        const s = getSession();
        if (!s) return { ok: false, reason: 'unauthenticated' };
        if (allowedRoles.length && !allowedRoles.includes(s.role)) return { ok: false, reason: 'forbidden' };
        return { ok: true, session: s };
    }

    // ─── Validation ──────────────────────────────────────────────────────────
    const Validate = {
        username: v => /^[a-zA-Z0-9_]{3,32}$/.test(v?.trim()) ? null : 'Username must be 3-32 alphanumeric/underscore chars.',
        email: v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v?.trim()) ? null : 'Enter a valid email address.',
        password: v => {
            if (!v || v.length < 8) return 'Password must be at least 8 characters.';
            if (!/[A-Z]/.test(v)) return 'Include at least one uppercase letter.';
            if (!/[0-9]/.test(v)) return 'Include at least one number.';
            return null;
        },
        required: (v, field) => v?.toString().trim() ? null : `${field} is required.`,
        phone: v => /^\+?[\d\s\-().]{7,20}$/.test(v?.trim()) ? null : 'Enter a valid phone number.',
    };

    function passwordStrength(pw) {
        let score = 0;
        if (!pw) return { score: 0, label: '', color: '' };
        if (pw.length >= 8) score++;
        if (pw.length >= 12) score++;
        if (/[A-Z]/.test(pw)) score++;
        if (/[0-9]/.test(pw)) score++;
        if (/[^A-Za-z0-9]/.test(pw)) score++;
        const map = [
            { score: 0, label: '', color: '', pct: 0 },
            { score: 1, label: 'Weak', color: 'var(--red-500)', pct: 20 },
            { score: 2, label: 'Fair', color: 'var(--yellow-500)', pct: 40 },
            { score: 3, label: 'Moderate', color: 'var(--yellow-400)', pct: 60 },
            { score: 4, label: 'Strong', color: 'var(--green-500)', pct: 80 },
            { score: 5, label: 'Very Strong', color: 'var(--green-400)', pct: 100 },
        ];
        return map[score];
    }

    // ─── User Operations ─────────────────────────────────────────────────────
    async function registerUser({ username, email, password, role, name, phone, tenantId, companyName, businessType, address }) {
        const errs = [];
        const ue = Validate.username(username); if (ue) errs.push(ue);
        const ee = Validate.email(email); if (ee) errs.push(ee);
        const pe = Validate.password(password); if (pe) errs.push(pe);
        if (errs.length) return { ok: false, errors: errs };

        const users = getUsers();
        if (users.find(u => u.username.toLowerCase() === username.toLowerCase()))
            return { ok: false, errors: ['Username already taken.'] };
        if (users.find(u => u.email.toLowerCase() === email.toLowerCase()))
            return { ok: false, errors: ['Email already registered.'] };

        const hash = await hashPassword(password);
        const id = `usr_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
        const user = { id, username, email, passwordHash: hash, role, name: name || username, phone: phone || null, avatarUrl: null, tenantId: tenantId || null, createdAt: new Date().toISOString(), status: 'active' };

        users.push(user);
        saveUsers(users);

        // Create associated tenant or client record
        if (role === 'tenant') {
            const tenants = getTenants();
            const tenantObj = { id: `tnt_${Date.now()}`, userId: id, companyName: companyName || name, businessType: businessType || null, address: address || null, email, phone: phone || null, status: 'active', plan: 'starter', createdAt: new Date().toISOString(), themeColor: '#2563eb', logoUrl: null, bgUrl: null, fontFamily: 'Inter', isConfigured: false };
            tenants.push(tenantObj);
            saveTenants(tenants);
        }
        if (role === 'client') {
            const clients = getClients();
            const clientObj = { id: `cli_${Date.now()}`, userId: id, name: name || username, email: email || null, phone: phone || null, address: address || null, tenantId: tenantId || null, status: 'pending', creditScore: 0, totalLoans: 0, activeLoans: 0, createdAt: new Date().toISOString() };
            clients.push(clientObj);
            saveClients(clients);
        }

        const { passwordHash: _, ...safeUser } = user;
        return { ok: true, user: safeUser };
    }

    async function loginUser(username, password) {
        if (!username?.trim() || !password) return { ok: false, error: 'Username and password are required.' };

        const users = getUsers();
        const user = users.find(u => u.username.toLowerCase() === username.toLowerCase().trim()
            || u.email.toLowerCase() === username.toLowerCase().trim());
        if (!user) return { ok: false, error: 'Invalid credentials.' };
        if (user.status !== 'active') return { ok: false, error: 'Account is suspended. Contact your administrator.' };

        const match = await verifyPassword(password, user.passwordHash);
        if (!match) return { ok: false, error: 'Invalid credentials.' };

        const session = setSession(user);
        const { passwordHash: _, ...safeUser } = user;
        return { ok: true, session, user: safeUser };
    }

    async function updateTenant(tenantId, updates) {
        const tenants = getTenants();
        const index = tenants.findIndex(t => t.id === tenantId);
        if (index === -1) return { ok: false, error: 'Tenant not found.' };

        const updated = { ...tenants[index], ...updates };

        tenants[index] = updated;
        saveTenants(tenants);
        return { ok: true, tenant: tenants[index] };
    }

    async function updateUser(userId, updates) {
        const users = getUsers();
        const index = users.findIndex(u => u.id === userId);
        if (index === -1) return { ok: false, error: 'User not found.' };

        const updated = { ...users[index], ...updates };

        users[index] = updated;
        saveUsers(users);

        // Update active session if it pertains to me
        const s = getSession();
        if (s && s.userId === userId) {
            if (updates.name) s.name = updates.name;
            sessionStorage.setItem(SESSION_KEY, JSON.stringify(s));
        }

        return { ok: true, user: users[index] };
    }

    // ─── Seed data ───────────────────────────────────────────────────────────
    async function seedIfEmpty() {
        if (getUsers().length > 0) return;
        const users = [
            { username: 'superadmin', email: 'superadmin@microfinance.local', password: 'Admin@1234', role: 'superadmin', name: 'Super Administrator' },
            { username: 'tenant_acme', email: 'acme@microfinance.local', password: 'Tenant@1234', role: 'tenant', name: 'Acme Finance', companyName: 'Acme Finance Ltd', businessType: 'Lending' },
            { username: 'client_juan', email: 'juan@demo.local', password: 'Client@1234', role: 'client', name: 'Juan dela Cruz', phone: '+63 912 345 6789' },
        ];
        for (const u of users) {
            await registerUser(u);
        }
    }

    // ─── Public API ──────────────────────────────────────────────────────────
    return {
        hashPassword, verifyPassword,
        registerUser, loginUser,
        getSession, setSession, clearSession, requireAuth,
        getUsers, saveUsers, updateUser,
        getTenants, saveTenants, updateTenant,
        getClients, saveClients,
        Validate, passwordStrength,
        seed: seedIfEmpty,
    };
})();
