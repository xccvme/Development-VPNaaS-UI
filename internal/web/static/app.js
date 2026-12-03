// VPNaaS console helpers: CSRF header for HTMX, modal close, sidebar, toasts.
// Dynamic text is only ever assigned via textContent.
(function () {
  'use strict';
  const meta = document.querySelector('meta[name="csrf-token"]');
  const toast = () => document.getElementById('toast');
  function showToast(message, ok) {
    const t = toast();
    if (!t) return;
    t.textContent = message;
    t.className = 'mb-4 rounded-lg border px-4 py-3 text-sm ' + (ok ? 'border-[#BADBCC] bg-[#E6F4EA] text-[#1E7B34]' : 'border-[#F5C2C7] bg-[#FDECEA] text-[#B3261E]');
    clearTimeout(showToast.timer);
    showToast.timer = setTimeout(() => { t.className = 'hidden'; }, ok ? 4000 : 10000);
  }
  function closeModal() {
    const m = document.getElementById('modal');
    if (m) m.replaceChildren();
  }
  document.addEventListener('htmx:configRequest', (e) => {
    if (meta) e.detail.headers['X-CSRF-Token'] = meta.content;
  });
  document.addEventListener('htmx:responseError', (e) => {
    const xhr = e.detail.xhr;
    let message = 'Permintaan gagal (HTTP ' + xhr.status + ')';
    try {
      const data = JSON.parse(xhr.responseText);
      if (data && typeof data.detail === 'string') message = data.detail;
    } catch (_) {
      if (xhr.responseText && xhr.responseText.length < 300 && !/</.test(xhr.responseText)) message = xhr.responseText.trim();
    }
    showToast(message, false);
  });
  document.addEventListener('htmx:sendError', () => showToast('Server dashboard tidak dapat dihubungi.', false));
  document.body.addEventListener('vpnaas:close', () => setTimeout(closeModal, 0));
  document.body.addEventListener('vpnaas:toast', (e) => showToast(String(e.detail.value || ''), true));
  document.addEventListener('click', (e) => {
    const target = e.target;
    if (!(target instanceof Element)) return;
    if (target.closest('[data-modal-close]') || target.matches('[data-modal]')) closeModal();
    const sidebar = document.getElementById('sidebar');
    const backdrop = document.getElementById('backdrop');
    if (target.closest('[data-sidebar-toggle]')) {
      sidebar.classList.toggle('-translate-x-full');
      backdrop.classList.toggle('hidden');
    } else if (target.closest('[data-sidebar-close]')) {
      sidebar.classList.add('-translate-x-full');
      backdrop.classList.add('hidden');
    }
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });

  // Row action menus (/akun, /koneksi): click-only. Native popover top-layer
  // avoids clipping by the horizontally scrolling table. Closes on outside
  // click, Escape, item selection, scroll/resize and HTMX swaps.
  let actions = null;
  function menuOf(root) { return root.querySelector('[role="menu"]'); }
  function closeActions(restore) {
    if (!actions) return;
    const root = actions, button = root.querySelector('[data-actions-toggle]'), menu = menuOf(root);
    actions = null;
    button.setAttribute('aria-expanded', 'false');
    if (menu.matches(':popover-open')) menu.hidePopover();
    if (restore && button.isConnected) button.focus();
  }
  function positionActions() {
    if (!actions || !actions.isConnected) { closeActions(false); return; }
    const button = actions.querySelector('[data-actions-toggle]'), menu = menuOf(actions);
    const r = button.getBoundingClientRect(), w = menu.offsetWidth, h = menu.offsetHeight;
    menu.style.left = Math.max(8, Math.min(r.right - w, window.innerWidth - w - 8)) + 'px';
    const below = r.bottom + 2;
    menu.style.top = Math.max(8, below + h <= window.innerHeight - 8 ? below : r.top - h - 2) + 'px';
  }
  function openActions(root, focusFirst) {
    closeActions(false);
    actions = root;
    const button = root.querySelector('[data-actions-toggle]'), menu = menuOf(root);
    if (!menu.matches(':popover-open')) menu.showPopover();
    button.setAttribute('aria-expanded', 'true');
    positionActions();
    if (focusFirst) { const first = menu.querySelector('[role="menuitem"]'); if (first) first.focus(); }
  }
  document.addEventListener('click', (e) => {
    if (!(e.target instanceof Element)) return;
    const toggle = e.target.closest('[data-actions-toggle]');
    if (toggle) {
      const root = toggle.closest('[data-row-actions]');
      if (actions === root) closeActions(false); else openActions(root, e.detail === 0);
      return;
    }
    if (!actions) return;
    if (!actions.contains(e.target) || e.target.closest('[role="menuitem"]')) closeActions(false);
  });
  document.addEventListener('keydown', (e) => {
    if (!actions) return;
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closeActions(true); return; }
    if (e.key === 'Tab') { closeActions(false); return; }
    const items = Array.from(menuOf(actions).querySelectorAll('[role="menuitem"]'));
    const index = items.indexOf(document.activeElement);
    if (['ArrowDown','ArrowUp','Home','End'].includes(e.key)) {
      e.preventDefault();
      const next = e.key === 'Home' ? 0 : e.key === 'End' ? items.length - 1 : (index + (e.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length;
      items[next].focus();
    }
  }, true);
  window.addEventListener('resize', () => closeActions(false));
  document.addEventListener('scroll', (e) => { if (!actions || !menuOf(actions).contains(e.target)) closeActions(false); }, true);
  document.addEventListener('htmx:beforeSwap', () => closeActions(false));

  // Pause hx-trigger="every 30s" table polling while the tab is hidden; polls
  // carry no triggering event, user actions (Muat ulang, search) always do.
  // On return, refresh once so the table is not stale.
  document.addEventListener('htmx:beforeRequest', (e) => {
    if (document.visibilityState === 'hidden' && !(e.detail.requestConfig && e.detail.requestConfig.triggeringEvent)) e.preventDefault();
  });
  let hiddenSince = 0;
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') { hiddenSince = Date.now(); return; }
    if (hiddenSince && Date.now() - hiddenSince > 30000 && window.htmx && !document.querySelector('#modal > *')) htmx.trigger(document.body, 'vpnaas:changed');
    hiddenSince = 0;
  });
})();

// Client-side CIDR list check (server validates again): one IPv4 CIDR per
// line or comma, max 8. Shows the browser's native validity message.
(function () {
  var re = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(3[0-2]|[12]?\d)$/;
  function check(el) {
    var max = parseInt(el.getAttribute("data-cidr-max") || "8", 10) || 8;
    var items = el.value.split(/[\s,]+/).filter(Boolean);
    var bad = items.filter(function (x) { return !re.test(x); });
    var msg = bad.length ? "CIDR IPv4 tidak valid: " + bad[0] : items.length > max ? "Maksimal " + max + " subnet" : "";
    el.setCustomValidity(msg);
  }
  document.addEventListener("input", function (e) {
    if (e.target.matches && e.target.matches("textarea[data-cidr-list]")) check(e.target);
  });
})();

// Guided Next/Back wizard, inline PKI toggles, and AWS-style Download Configuration picker.
// Strictly CSP-safe: DOM-only updates via textContent and attributes.
(function () {
  'use strict';

  function syncAuthPanels(root) {
    if (!(root instanceof Element)) return;
    const authEl = root.querySelector('[data-auth-select]');
    if (!authEl) return;
    const auth = authEl.value || '';
    root.querySelectorAll('[data-show-auth]').forEach((panel) => {
      const allowed = (panel.getAttribute('data-show-auth') || '').split(',');
      const visible = allowed.includes(auth);
      panel.hidden = !visible;
    });
    const pw = root.querySelector('input[name="password"][data-pw-create="1"]');
    if (pw) pw.required = (auth === 'eap-mschapv2');

    const certModeChecked = root.querySelector('input[name="cert_mode"]:checked');
    const certMode = certModeChecked ? certModeChecked.value : 'existing';
    root.querySelectorAll('[data-show-cert-mode]').forEach((panel) => {
      panel.hidden = (panel.getAttribute('data-show-cert-mode') !== certMode);
    });

    const noExp = root.querySelector('input[type="checkbox"][name="cert_no_expiration"]');
    const days = root.querySelector('input[name="cert_validity_days"]');
    if (noExp && days) days.disabled = noExp.checked;

    const accessModeChecked = root.querySelector('input[name="access_mode"]:checked');
    if (accessModeChecked) {
      const am = accessModeChecked.value;
      root.querySelectorAll('[data-show-access-mode]').forEach((panel) => {
        panel.hidden = (panel.getAttribute('data-show-access-mode') !== am);
      });
    }
  }

  function updateSummary(form) {
    const kind = form.getAttribute('data-wizard');
    const set = (k, val) => {
      const el = form.querySelector('[data-summary-field="' + k + '"]');
      if (el) el.textContent = val || '—';
    };
    if (kind === 'site') {
      const name = (form.querySelector('[name="name"]') || {}).value || '';
      const addr = (form.querySelector('[name="address"]') || {}).value || '%any (NAT)';
      const auth = (form.querySelector('[name="auth_method"]') || {}).value || 'psk';
      let authText = 'Pre-Shared Key (PSK)';
      if (auth === 'pubkey') {
        const cm = (form.querySelector('input[name="cert_mode"]:checked') || {}).value || 'existing';
        if (cm === 'new') {
          const cn = (form.querySelector('[name="cert_name"]') || {}).value || (name ? name + '-cert' : 'auto');
          const ne = (form.querySelector('input[type="checkbox"][name="cert_no_expiration"]') || {}).checked;
          const vd = (form.querySelector('[name="cert_validity_days"]') || {}).value || '365';
          authText = 'X.509 (Buat Baru: ' + cn + ', ' + (ne ? 'No Expiration' : vd + ' hari') + ')';
        } else {
          const sel = form.querySelector('select[name="cert_id"]');
          const lbl = sel && sel.selectedOptions[0] ? sel.selectedOptions[0].textContent : 'Belum dipilih';
          authText = 'X.509 (Existing: ' + lbl + ')';
        }
      }
      const subs = ((form.querySelector('[name="subnets"]') || {}).value || '').split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean).join(', ');
      const localTs = ((form.querySelector('[name="local_ts"]') || {}).value || '').split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean).join(', ');
      const vpc = (form.querySelector('input[type="checkbox"][name="allow_vpc"]') || {}).checked;
      const peers = Array.from(form.querySelectorAll('input[name="peer_sites"]:checked')).map((cb) => cb.getAttribute('data-label') || cb.value);
      const access = (localTs ? ['Local Proxy ID: ' + localTs] : (vpc ? ['VPC / LAN'] : [])).concat(peers.map((p) => '⇄ ' + p));
      const sa = (form.querySelector('[name="start_action"]') || {}).value || 'none';
      const ikeLt = (form.querySelector('[name="ike_lifetime"]') || {}).value || '86400';
      const espLt = (form.querySelector('[name="esp_lifetime"]') || {}).value || '86400';
      const dpd = (form.querySelector('[name="dpd_delay"]') || {}).value || '30';
      set('name', name + ' (' + (addr.trim() || '%any') + ')');
      set('auth', authText);
      set('subnets', subs);
      set('peering', access.length ? access.join(', ') : 'Isolated (default-deny)');
      set('crypto', 'start_action=' + sa + ' · Phase1=' + ikeLt + 's · Phase2=' + espLt + 's · DPD=' + dpd + 's');
    } else if (kind === 'user') {
      const uname = (form.querySelector('[name="username"]') || {}).value || '';
      const auth = (form.querySelector('[name="auth_method"]') || {}).value || 'eap-mschapv2';
      let authText = 'EAP-MSCHAPv2 (Username & Password)';
      if (auth !== 'eap-mschapv2') {
        const cm = (form.querySelector('input[name="cert_mode"]:checked') || {}).value || 'existing';
        const prefix = auth === 'eap-tls' ? 'EAP-TLS' : 'X.509';
        if (cm === 'new') {
          const cn = (form.querySelector('[name="cert_name"]') || {}).value || (uname ? uname + '-cert' : 'auto');
          const ne = (form.querySelector('input[type="checkbox"][name="cert_no_expiration"]') || {}).checked;
          const vd = (form.querySelector('[name="cert_validity_days"]') || {}).value || '365';
          authText = prefix + ' (Buat Baru: ' + cn + ', ' + (ne ? 'No Expiration' : vd + ' hari') + ')';
        } else {
          const sel = form.querySelector('select[name="cert_id"]');
          const lbl = sel && sel.selectedOptions[0] ? sel.selectedOptions[0].textContent : 'Belum dipilih';
          authText = prefix + ' (Existing: ' + lbl + ')';
        }
      }
      const am = (form.querySelector('input[name="access_mode"]:checked') || {}).value || 'direct';
      const targets = [];
      let modeLabel = 'Select Access Target';
      if (am === 'group') {
        modeLabel = 'Access Target by C2S Group';
        const checkedGroups = Array.from(form.querySelectorAll('input[name="groups"]:checked')).map((cb) => cb.getAttribute('data-label') || cb.value);
        if (checkedGroups.length) targets.push('Group: ' + checkedGroups.join(', '));
      } else {
        if ((form.querySelector('input[type="checkbox"][name="allow_vpc"]') || {}).checked) targets.push('VPC / LAN');
        if ((form.querySelector('input[type="checkbox"][name="allow_all_sites"]') || {}).checked) targets.push('All Sites');
        form.querySelectorAll('input[name="allowed_sites"]:checked').forEach((cb) => targets.push('Site: ' + (cb.getAttribute('data-label') || cb.value)));
        const cidrs = ((form.querySelector('[name="allowed_cidrs"]') || {}).value || '').split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
        if (cidrs.length) targets.push('CIDR: ' + cidrs.join(', '));
      }
      const mode = (form.querySelector('[name="traffic_mode"]') || {}).value === 'full' ? 'Full tunnel' : 'Split tunnel';
      const maxS = (form.querySelector('[name="max_sessions"]') || {}).value || '3';
      set('username', uname);
      set('auth', authText);
      set('access_mode', modeLabel);
      set('targets', targets.length ? targets.join(' · ') : 'None');
      set('mode', mode + ' · Max ' + maxS + ' sessions');
    }
  }

  function showWizardStep(form, step) {
    const panels = Array.from(form.querySelectorAll('[data-wizard-step]'));
    if (!panels.length) return;
    const total = panels.length;
    const n = Math.max(1, Math.min(total, step));
    form.dataset.currentStep = String(n);
    panels.forEach((p) => {
      p.hidden = (parseInt(p.getAttribute('data-wizard-step'), 10) !== n);
    });
    form.querySelectorAll('[data-wizard-pill]').forEach((pill) => {
      const idx = parseInt(pill.getAttribute('data-wizard-pill'), 10);
      pill.classList.toggle('is-active', idx === n);
      pill.classList.toggle('is-done', idx < n);
    });
    const prevBtn = form.querySelector('[data-wizard-prev]');
    const nextBtn = form.querySelector('[data-wizard-next]');
    const submitBtn = form.querySelector('[data-wizard-submit]');
    if (prevBtn) prevBtn.hidden = (n === 1);
    if (nextBtn) nextBtn.hidden = (n === total);
    if (submitBtn) submitBtn.hidden = (n !== total);
    syncAuthPanels(form);
    if (n === total) updateSummary(form);
  }

  function validateStep(form, step) {
    const panel = form.querySelector('[data-wizard-step="' + step + '"]');
    if (!panel) return true;
    const fields = panel.querySelectorAll('input, select, textarea');
    for (const el of fields) {
      if (el.disabled || el.type === 'hidden') continue;
      if (el.closest('[hidden]')) continue;
      if (!el.reportValidity()) return false;
    }
    if (step === 1) {
      const auth = (form.querySelector('[data-auth-select]') || {}).value || '';
      const needsCert = (auth === 'pubkey' || auth === 'eap-tls');
      if (needsCert) {
        const cm = (form.querySelector('input[name="cert_mode"]:checked') || {}).value || 'existing';
        if (cm === 'existing') {
          const sel = form.querySelector('select[name="cert_id"]');
          if (sel && !sel.value) {
            sel.setCustomValidity('Pilih sertifikat yang ada, atau pilih "Create New Certificate Now".');
            sel.reportValidity();
            sel.setCustomValidity('');
            return false;
          }
        }
      }
    }
    if (step === 2 && form.getAttribute('data-wizard') === 'user') {
      const am = (form.querySelector('input[name="access_mode"]:checked') || {}).value || 'direct';
      if (am === 'group') {
        const checked = form.querySelectorAll('input[name="groups"]:checked');
        if (checked.length === 0) {
          const target = form.querySelector('input[name="groups"]') || form.querySelector('input[name="access_mode"][value="group"]');
          if (target) {
            target.setCustomValidity('Pilih minimal satu C2S Group (buat di menu C2S Groups jika belum ada).');
            target.reportValidity();
            target.setCustomValidity('');
          }
          return false;
        }
      } else {
        const hasVPC = (form.querySelector('input[type="checkbox"][name="allow_vpc"]') || {}).checked;
        const hasAll = (form.querySelector('input[type="checkbox"][name="allow_all_sites"]') || {}).checked;
        const hasSite = form.querySelectorAll('input[name="allowed_sites"]:checked').length > 0;
        const hasCIDR = ((form.querySelector('[name="allowed_cidrs"]') || {}).value || '').trim().length > 0;
        if (!hasVPC && !hasAll && !hasSite && !hasCIDR) {
          const target = form.querySelector('[name="allowed_cidrs"]') || form.querySelector('input[type="checkbox"][name="allow_vpc"]');
          if (target) {
            target.setCustomValidity('Pilih minimal satu Access Target (VPC, Site S2S, atau Additional CIDRs).');
            target.reportValidity();
            target.setCustomValidity('');
          }
          return false;
        }
      }
    }
    return true;
  }

  const AWS_CATALOG = {
    strongswan: {
      platforms: [{ value: 'linux', label: 'Linux (Debian / Ubuntu / RHEL)' }],
      software: [
        { value: 'swanctl', label: 'strongSwan 5.8+ / 6.x (swanctl, up to 6.1.0)', hint: 'Recommended. Save to /etc/swanctl/conf.d/ and run: sudo swanctl --load-all' },
        { value: 'ipsec_conf', label: 'strongSwan 5.5.1–5.7.x (legacy ipsec.conf)', hint: 'Legacy format (/etc/ipsec.conf & /etc/ipsec.secrets).' }
      ]
    },
    generic_json: {
      platforms: [{ value: 'other', label: 'Other Platforms (Manual / Cross-Platform)' }],
      software: [
        { value: 'json', label: 'Profile JSON (.json)', hint: 'Structured IKEv2 FIPS parameters, subnets, and credentials/CA for manual setup.' },
        { value: 'generic', label: 'Manual Config Sheet (.conf)', hint: 'Plain-text IKEv2 Phase 1/2, Traffic Selectors, and NAT bypass guide.' }
      ]
    }
  };

  function syncAwsDownload(box, vendorChanged) {
    const siteId = box.getAttribute('data-site-id');
    const vendorSel = box.querySelector('[data-dl-vendor]');
    const platSel = box.querySelector('[data-dl-platform]');
    const softSel = box.querySelector('[data-dl-software]');
    const link = box.querySelector('[data-dl-link]');
    const hint = box.querySelector('[data-dl-hint]');
    if (!siteId || !vendorSel || !platSel || !softSel || !link) return;
    const cat = AWS_CATALOG[vendorSel.value] || AWS_CATALOG.strongswan;
    if (vendorChanged || platSel.options.length === 0) {
      platSel.replaceChildren(...cat.platforms.map((p) => new Option(p.label, p.value)));
    }
    if (vendorChanged || softSel.options.length === 0) {
      softSel.replaceChildren(...cat.software.map((s) => new Option(s.label, s.value)));
    }
    const chosen = cat.software.find((s) => s.value === softSel.value) || cat.software[0];
    link.href = '/unduh/sites/' + siteId + '/' + chosen.value;
    if (hint) hint.textContent = chosen.hint;
  }

  function initInteractive(scope) {
    if (!(scope instanceof Element || scope instanceof Document)) return;
    scope.querySelectorAll('form[data-wizard]').forEach((form) => {
      const initial = parseInt(form.getAttribute('data-initial-step') || '1', 10) || 1;
      showWizardStep(form, initial);
    });
    scope.querySelectorAll('form:not([data-wizard])').forEach((form) => {
      if (form.querySelector('[data-auth-select]')) syncAuthPanels(form);
    });
    scope.querySelectorAll('[data-aws-download]').forEach((box) => syncAwsDownload(box, true));
  }

  document.addEventListener('click', (e) => {
    if (!(e.target instanceof Element)) return;
    const next = e.target.closest('[data-wizard-next]');
    if (next) {
      const form = next.closest('form[data-wizard]');
      if (!form) return;
      const cur = parseInt(form.dataset.currentStep || '1', 10);
      if (validateStep(form, cur)) showWizardStep(form, cur + 1);
      return;
    }
    const prev = e.target.closest('[data-wizard-prev]');
    if (prev) {
      const form = prev.closest('form[data-wizard]');
      if (!form) return;
      const cur = parseInt(form.dataset.currentStep || '1', 10);
      showWizardStep(form, cur - 1);
      return;
    }
    const pill = e.target.closest('[data-wizard-pill].is-done');
    if (pill) {
      const form = pill.closest('form[data-wizard]');
      if (!form) return;
      showWizardStep(form, parseInt(pill.getAttribute('data-wizard-pill'), 10));
    }
  });

  document.addEventListener('change', (e) => {
    if (!(e.target instanceof Element)) return;
    if (e.target.matches('[data-auth-select], input[name="cert_mode"], input[name="cert_no_expiration"], input[name="access_mode"]')) {
      const form = e.target.closest('form');
      if (form) {
        syncAuthPanels(form);
        if (form.hasAttribute('data-wizard') && parseInt(form.dataset.currentStep || '1', 10) === 3) updateSummary(form);
      }
    }
    if (e.target.matches('[data-dl-vendor]')) {
      const box = e.target.closest('[data-aws-download]');
      if (box) syncAwsDownload(box, true);
    } else if (e.target.matches('[data-dl-software]')) {
      const box = e.target.closest('[data-aws-download]');
      if (box) syncAwsDownload(box, false);
    }
  });

  document.addEventListener('DOMContentLoaded', () => initInteractive(document));
  document.addEventListener('htmx:afterSwap', (e) => initInteractive(e.detail.target || document));

  // Password / PSK visibility eye toggles and Detail Account Credentials Vault (default hidden).
  document.addEventListener('click', (e) => {
    if (!(e.target instanceof Element)) return;
    const pwBtn = e.target.closest('[data-pw-toggle]');
    if (pwBtn) {
      e.preventDefault();
      const wrap = pwBtn.closest('.pw-field');
      const input = wrap ? wrap.querySelector('input') : null;
      if (!input) return;
      const showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      pwBtn.setAttribute('aria-pressed', showing ? 'false' : 'true');
      pwBtn.setAttribute('aria-label', showing ? 'Show secret' : 'Hide secret');
      return;
    }
    const vaultBtn = e.target.closest('[data-vault-toggle]');
    if (vaultBtn) {
      e.preventDefault();
      const box = vaultBtn.closest('[data-vault]');
      if (!box) return;
      const uEl = box.querySelector('[data-vault-user]');
      const pEl = box.querySelector('[data-vault-pass]');
      const lbl = vaultBtn.querySelector('[data-vault-label]');
      const isOpen = vaultBtn.getAttribute('aria-pressed') === 'true';
      if (isOpen) {
        if (uEl) uEl.textContent = '••••••••';
        if (pEl) pEl.textContent = '••••••••••••';
        vaultBtn.setAttribute('aria-pressed', 'false');
        vaultBtn.setAttribute('aria-label', 'Show credentials');
        if (lbl) lbl.textContent = 'Show';
        return;
      }
      const url = box.getAttribute('data-vault-url');
      if (!url) return;
      vaultBtn.disabled = true;
      fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
        .then((res) => res.json().then((data) => ({ ok: res.ok, data })))
        .then(({ ok, data }) => {
          if (!ok) {
            const msg = (data && data.detail) ? data.detail : 'Gagal memuat kredensial akun';
            if (uEl) uEl.textContent = msg;
            return;
          }
          if (uEl) uEl.textContent = data.username || '—';
          if (pEl) pEl.textContent = data.password || '—';
          vaultBtn.setAttribute('aria-pressed', 'true');
          vaultBtn.setAttribute('aria-label', 'Hide credentials');
          if (lbl) lbl.textContent = 'Hide';
        })
        .catch(() => {
          if (uEl) uEl.textContent = 'Gagal memuat kredensial';
        })
        .finally(() => {
          vaultBtn.disabled = false;
        });
    }
  });
})();
