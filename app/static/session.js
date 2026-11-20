(async function initCorporateSession() {
    try {
        const res = await fetch('/api/v1/auth/me');
        if (res.status === 401) {
            if (!location.pathname.startsWith('/login')) {
                location.href = '/login';
            }
            return;
        }
        if (!res.ok) return;
        const user = await res.json();
        window.__CURRENT_USER__ = user;

        // 1. Inject Admin nav link if user is admin
        const nav = document.querySelector('.sidebar nav');
        if (nav && user.role === 'admin' && !nav.querySelector('a[href="/admin"]')) {
            const a = document.createElement('a');
            a.href = '/admin';
            a.textContent = 'Administração';
            if (location.pathname === '/admin') a.className = 'active';
            nav.appendChild(a);
        }

        // 2. Render user badge + Logout button in sidebar footer
        const footer = document.querySelector('.side-footer');
        if (footer) {
            const safeUser = String(user.username || 'usuário').replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
            const roleLabel = String(user.role || 'viewer').toUpperCase();
            footer.style.display = 'flex';
            footer.style.flexDirection = 'column';
            footer.style.alignItems = 'stretch';
            footer.style.gap = '10px';
            footer.innerHTML = `
                <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
                    <div style="display:flex;align-items:center;min-width:0;">
                        <span class="status-dot"></span>
                        <span style="color:#ffffff;font-weight:700;font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${safeUser}">${safeUser}</span>
                    </div>
                    <span style="font-size:9.5px;font-weight:800;letter-spacing:.06em;padding:2px 7px;border-radius:999px;background:rgba(255,255,255,.16);color:#8ce5be;border:1px solid rgba(255,255,255,.22);">${roleLabel}</span>
                </div>
                <form method="post" action="/auth/logout" style="margin:0;">
                    <button type="submit" style="width:100%;padding:7px 10px;font-size:12px;font-weight:650;background:rgba(255,255,255,.10);color:#ffffff;border:1px solid rgba(255,255,255,.24);border-radius:7px;cursor:pointer;">Sair do Sistema</button>
                </form>
            `;
        }
    } catch (e) {
        console.warn('Session check warning:', e);
    }
})();
