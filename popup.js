// Browser compatibility shim — works in Chrome and Firefox/Zen
const ext = typeof browser !== 'undefined' ? browser : chrome;

// ─── JWT helper ──────────────────────────────────────────────────────────────

function getUserIdFromToken(token) {
  try {
    const base64Url = token.split('.')[1];
    const base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
    const payload = JSON.parse(atob(base64));
    return payload.sub;
  } catch {
    return null;
  }
}

// ─── PKCE helpers ────────────────────────────────────────────────────────────

function generateCodeVerifier() {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  return btoa(String.fromCharCode(...array))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

async function generateCodeChallenge(verifier) {
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

// ─── Auth ─────────────────────────────────────────────────────────────────────

async function getAccessToken() {
  const { access_token, refresh_token, expires_at } = await ext.storage.local.get([
    'access_token', 'refresh_token', 'expires_at',
  ]);
  if (!access_token) return null;
  if (expires_at && Date.now() > expires_at - 60_000) {
    return refreshAccessToken(refresh_token);
  }
  return access_token;
}

async function refreshAccessToken(refreshToken) {
  if (!refreshToken) return null;
  try {
    const res = await fetch(`${CONFIG.supabaseUrl}/auth/v1/token?grant_type=refresh_token`, {
      method: 'POST',
      headers: { 'apikey': CONFIG.supabaseAnonKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });
    if (!res.ok) throw new Error('Refresh failed');
    const data = await res.json();
    await storeSession(data);
    return data.access_token;
  } catch {
    await ext.storage.local.remove(['access_token', 'refresh_token', 'expires_at']);
    return null;
  }
}

async function storeSession({ access_token, refresh_token, expires_in }) {
  await ext.storage.local.set({
    access_token,
    refresh_token,
    expires_at: Date.now() + (expires_in ?? 3600) * 1000,
  });
}

async function login() {
  const redirectURL = ext.identity.getRedirectURL();
  const codeVerifier = generateCodeVerifier();
  const codeChallenge = await generateCodeChallenge(codeVerifier);

  const authURL = new URL(`${CONFIG.supabaseUrl}/auth/v1/authorize`);
  authURL.searchParams.set('provider', 'google');
  authURL.searchParams.set('redirect_to', redirectURL);
  authURL.searchParams.set('code_challenge', codeChallenge);
  authURL.searchParams.set('code_challenge_method', 'S256');

  const resultUrl = await ext.identity.launchWebAuthFlow({ url: authURL.toString(), interactive: true });

  // Try PKCE code exchange first, fall back to implicit (hash) tokens
  const parsed = new URL(resultUrl);
  const code = parsed.searchParams.get('code');

  if (code) {
    const res = await fetch(`${CONFIG.supabaseUrl}/auth/v1/token?grant_type=pkce`, {
      method: 'POST',
      headers: { 'apikey': CONFIG.supabaseAnonKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ auth_code: code, code_verifier: codeVerifier }),
    });
    if (!res.ok) throw new Error('Token exchange failed');
    const data = await res.json();
    await storeSession(data);
    return data.access_token;
  }

  // Implicit flow fallback: tokens in URL hash
  const hash = new URLSearchParams(parsed.hash.substring(1));
  const access_token = hash.get('access_token');
  const refresh_token = hash.get('refresh_token');
  const expires_in = parseInt(hash.get('expires_in') ?? '3600');
  if (!access_token) throw new Error('Login failed: no token returned');
  await storeSession({ access_token, refresh_token, expires_in });
  return access_token;
}

async function logout() {
  await ext.storage.local.remove(['access_token', 'refresh_token', 'expires_at']);
}

// ─── Supabase REST helpers ────────────────────────────────────────────────────

async function supabase(path, token, options = {}) {
  const res = await fetch(`${CONFIG.supabaseUrl}/rest/v1${path}`, {
    ...options,
    headers: {
      'apikey': CONFIG.supabaseAnonKey,
      'Authorization': `Bearer ${token}`,
      'Content-Type': 'application/json',
      'Prefer': 'return=minimal',
      ...(options.headers ?? {}),
    },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.message || `API error ${res.status}`);
  }
  if (res.status === 204 || res.headers.get('content-length') === '0') return null;
  return res.json();
}

async function fetchBuckets(token) {
  return supabase('/buckets?select=id,title,color&order=title', token);
}

async function createReminder(token, payload) {
  return supabase('/saved_items', token, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

let datePicker = null;

// ─── UI helpers ───────────────────────────────────────────────────────────────

function showView(id) {
  document.querySelectorAll('.view').forEach(v => v.classList.add('hidden'));
  document.getElementById(id).classList.remove('hidden');
}

function setLoading(on) {
  document.getElementById('loading').classList.toggle('hidden', !on);
}

function showError(elId, msg) {
  const el = document.getElementById(elId);
  el.textContent = msg;
  el.classList.remove('hidden');
}

function hideError(elId) {
  document.getElementById(elId).classList.add('hidden');
}

// Default date: tomorrow; returns "YYYY-MM-DD"
function defaultDate() {
  const d = new Date();
  d.setDate(d.getDate() + 1);
  return d.toISOString().slice(0, 10);
}

function getSelectedFrequency() {
  return document.querySelector('.pill.active')?.dataset.value ?? 'weekly';
}

// ─── Init ─────────────────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', async () => {
  setLoading(true);

  try {
    const token = await getAccessToken();
    if (!token) {
      showView('view-login');
    } else {
      await initForm(token);
      showView('view-form');
    }
  } catch (e) {
    showView('view-login');
  } finally {
    setLoading(false);
  }

  // Login button
  document.getElementById('btn-login').addEventListener('click', async () => {
    hideError('login-error');
    setLoading(true);
    try {
      const token = await login();
      await initForm(token);
      showView('view-form');
    } catch (e) {
      showError('login-error', e.message || 'Sign-in failed. Please try again.');
    } finally {
      setLoading(false);
    }
  });

  // Logout button
  document.getElementById('btn-logout').addEventListener('click', async () => {
    await logout();
    showView('view-login');
  });

  // Frequency pill buttons
  document.getElementById('freq-pills').addEventListener('click', e => {
    const pill = e.target.closest('.pill');
    if (!pill) return;
    document.querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
    pill.classList.add('active');
    const isCustom = pill.dataset.value === 'custom';
    document.getElementById('field-custom-days').classList.toggle('hidden', !isCustom);
    document.getElementById('input-custom-days').required = isCustom;
  });

  // More options toggle
  document.getElementById('more-options-toggle').addEventListener('click', () => {
    const body = document.getElementById('more-options-body');
    const arrow = document.getElementById('toggle-arrow');
    const isHidden = body.classList.toggle('hidden');
    arrow.classList.toggle('open', !isHidden);
  });

  // Form submit
  document.getElementById('reminder-form').addEventListener('submit', async e => {
    e.preventDefault();
    hideError('form-error');

    const token = await getAccessToken();
    if (!token) { showView('view-login'); return; }

    const frequency = getSelectedFrequency();
    const customDays = document.getElementById('input-custom-days').value;

    if (frequency === 'custom' && (!customDays || parseInt(customDays) < 1)) {
      showError('form-error', 'Enter a valid number of days for the custom interval.');
      return;
    }

    const date = datePicker.formatDate(datePicker.selectedDates[0], 'Y-m-d');
    const time = document.getElementById('input-time').value || '09:00';
    const notification_time = new Date(`${date}T${time}`).toISOString();

    const title = document.getElementById('input-title').value.trim();
    const freqLabel = document.querySelector('.pill.active')?.textContent ?? frequency;

    const payload = {
      user_id: getUserIdFromToken(token),
      title,
      url: document.getElementById('input-url').value.trim(),
      frequency,
      notification_time,
      status: 'active',
      ignored_count: 0,
      muted: false,
      notes: document.getElementById('input-notes').value.trim() || null,
      bucket_id: document.getElementById('input-bucket').value || null,
      custom_interval_days: frequency === 'custom' ? parseInt(customDays) : null,
      deadline: null,
    };

    setLoading(true);
    try {
      await createReminder(token, payload);
      document.getElementById('success-msg').textContent = `"${title}" — ${freqLabel}`;
      showView('view-success');
    } catch (e) {
      showError('form-error', e.message || 'Failed to save. Please try again.');
    } finally {
      setLoading(false);
    }
  });

  // Add another button
  document.getElementById('btn-add-another').addEventListener('click', async () => {
    const token = await getAccessToken();
    if (token) {
      await initForm(token);
      showView('view-form');
    } else {
      showView('view-login');
    }
  });
});

// ─── Form initialisation ─────────────────────────────────────────────────────

async function initForm(token) {
  // Pre-fill URL and title from the active tab
  try {
    const [tab] = await ext.tabs.query({ active: true, currentWindow: true });
    if (tab) {
      document.getElementById('input-title').value = tab.title ?? '';
      document.getElementById('input-url').value = tab.url ?? '';
    }
  } catch {
    // activeTab not available, leave blank
  }

  if (datePicker) datePicker.destroy();
  datePicker = flatpickr('#input-date', {
    dateFormat: 'J F Y',
    altInput: false,
    defaultDate: defaultDate(),
    minDate: 'today',
  });
  document.getElementById('input-time').value = '09:00';

  // Reset frequency pills to weekly
  document.querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
  document.querySelector('.pill[data-value="weekly"]').classList.add('active');
  document.getElementById('field-custom-days').classList.add('hidden');
  document.getElementById('input-custom-days').required = false;

  // Reset more options
  document.getElementById('more-options-body').classList.add('hidden');
  document.getElementById('toggle-arrow').classList.remove('open');
  document.getElementById('input-notes').value = '';
  hideError('form-error');

  // Load buckets into select
  const bucketSelect = document.getElementById('input-bucket');
  bucketSelect.innerHTML = '<option value="">— None —</option>';
  try {
    const buckets = await fetchBuckets(token);
    if (buckets?.length) {
      buckets.forEach(({ id, title }) => {
        const opt = document.createElement('option');
        opt.value = id;
        opt.textContent = title;
        bucketSelect.appendChild(opt);
      });
    }
  } catch {
    // Non-fatal: bucket list stays empty
  }
}
