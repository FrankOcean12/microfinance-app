/**
 * MicroFinance UI Utilities
 */
const UI = (() => {

    // ─── Toasts ──────────────────────────────────────────────────────────────
    let container;
    function getContainer() {
        if (!container) {
            container = document.createElement('div');
            container.className = 'toast-container';
            document.body.appendChild(container);
        }
        return container;
    }

    function toast(message, type = 'info', duration = 3500) {
        const el = document.createElement('div');
        el.className = `toast toast-${type}`;
        el.textContent = message;
        getContainer().prepend(el);
        setTimeout(() => {
            el.style.animation = 'toastOut .3s ease forwards';
            setTimeout(() => el.remove(), 300);
        }, duration);
    }

    const notify = {
        success: (msg, dur) => toast(msg, 'success', dur),
        error: (msg, dur) => toast(msg, 'danger', dur),
        info: (msg, dur) => toast(msg, 'info', dur),
        warning: (msg, dur) => toast(msg, 'warning', dur),
    };

    // ─── Modals ──────────────────────────────────────────────────────────────
    function openModal(id) {
        const el = document.getElementById(id);
        if (el) { el.classList.add('open'); document.body.style.overflow = 'hidden'; }
    }
    function closeModal(id) {
        const el = document.getElementById(id);
        if (el) { el.classList.remove('open'); document.body.style.overflow = ''; }
    }
    function closeAllModals() {
        document.querySelectorAll('.overlay.open').forEach(el => {
            el.classList.remove('open');
        });
        document.body.style.overflow = '';
    }

    // Close modal on overlay click
    document.addEventListener('click', e => {
        if (e.target.classList.contains('overlay')) closeAllModals();
        if (e.target.classList.contains('modal-close')) {
            const overlay = e.target.closest('.overlay');
            if (overlay) { overlay.classList.remove('open'); document.body.style.overflow = ''; }
        }
    });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') closeAllModals(); });

    // ─── Loading Buttons ──────────────────────────────────────────────────────
    function setLoading(btn, loading, originalText) {
        if (loading) {
            btn._originalHtml = btn.innerHTML;
            btn.disabled = true;
            btn.innerHTML = `<span class="spinner"></span>`;
        } else {
            btn.disabled = false;
            btn.innerHTML = btn._originalHtml || originalText || btn.innerHTML;
        }
    }

    // ─── Form helpers ─────────────────────────────────────────────────────────
    function showError(inputId, message) {
        const input = document.getElementById(inputId);
        if (!input) return;
        input.classList.add('error');
        let errEl = input.parentElement.querySelector('.form-error');
        if (!errEl) {
            errEl = document.createElement('div');
            errEl.className = 'form-error';
            input.parentElement.appendChild(errEl);
        }
        errEl.textContent = message;
    }

    function clearError(inputId) {
        const input = document.getElementById(inputId);
        if (!input) return;
        input.classList.remove('error');
        const errEl = input.parentElement.querySelector('.form-error');
        if (errEl) errEl.textContent = '';
    }

    function clearAllErrors(formEl) {
        formEl.querySelectorAll('.form-control.error').forEach(el => el.classList.remove('error'));
        formEl.querySelectorAll('.form-error').forEach(el => el.textContent = '');
    }

    function showErrors(errors, formEl) {
        if (formEl) clearAllErrors(formEl);
        errors.forEach(e => notify.error(e));
    }

    // ─── Password Visibility Toggle ───────────────────────────────────────────
    function bindPasswordToggle(inputId, toggleId) {
        const input = document.getElementById(inputId);
        const toggle = document.getElementById(toggleId);
        if (!input || !toggle) return;
        toggle.addEventListener('click', () => {
            const show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            toggle.textContent = show ? '🙈' : '👁️';
        });
    }

    // ─── Password Strength Meter ──────────────────────────────────────────────
    function bindStrengthMeter(inputId, fillId, labelId) {
        const input = document.getElementById(inputId);
        const fill = document.getElementById(fillId);
        const label = document.getElementById(labelId);
        if (!input || !fill) return;
        input.addEventListener('input', () => {
            const s = Auth.passwordStrength(input.value);
            fill.style.width = s.pct + '%';
            fill.style.background = s.color;
            if (label) label.textContent = s.label;
        });
    }

    // ─── Redirect helpers ─────────────────────────────────────────────────────
    function redirect(url) { window.location.href = url; }

    // ─── Format helpers ───────────────────────────────────────────────────────
    function formatDate(iso) {
        if (!iso) return '—';
        return new Date(iso).toLocaleDateString('en-PH', { year: 'numeric', month: 'short', day: 'numeric' });
    }
    function formatCurrency(n) {
        return '₱ ' + Number(n || 0).toLocaleString('en-PH', { minimumFractionDigits: 2 });
    }

    return { notify, openModal, closeModal, closeAllModals, setLoading, showError, clearError, clearAllErrors, showErrors, bindPasswordToggle, bindStrengthMeter, redirect, formatDate, formatCurrency };
})();
