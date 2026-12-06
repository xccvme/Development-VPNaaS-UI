package auth

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newManager() *Manager {
	return New([]byte(strings.Repeat("k", 64)), false)
}

func TestCredentialsFailClosedAndEnvAndHash(t *testing.T) {
	// Fail-closed when neither ADMIN_PASSWORD nor ADMIN_PASSWORD_HASH is configured.
	t.Setenv("ADMIN_USERNAME", "")
	t.Setenv("ADMIN_PASSWORD", "")
	t.Setenv("ADMIN_PASSWORD_HASH", "")
	if CredentialsConfigured() {
		t.Fatal("expected CredentialsConfigured() == false when unset")
	}
	if CheckCredentials("admin", "admin") || CheckCredentials("admin", "") {
		t.Fatal("default/empty credentials must be rejected (fail-closed)")
	}

	// Plaintext ADMIN_PASSWORD env works in constant time.
	t.Setenv("ADMIN_PASSWORD", "Str0ng-Env-Pass!")
	if !CredentialsConfigured() {
		t.Fatal("expected CredentialsConfigured() == true")
	}
	if !CheckCredentials("admin", "Str0ng-Env-Pass!") {
		t.Fatal("valid env password rejected")
	}
	for _, c := range [][2]string{{"admin", "wrong"}, {"root", "Str0ng-Env-Pass!"}, {"", ""}, {"é", "Str0ng-Env-Pass!"}, {"admin ", "Str0ng-Env-Pass!"}} {
		if CheckCredentials(c[0], c[1]) {
			t.Fatalf("%q accepted", c)
		}
	}

	// ADMIN_PASSWORD_HASH (PBKDF2-SHA256) takes precedence over ADMIN_PASSWORD.
	h, err := HashPassword("Hashed-Admin-Pass-2026!")
	if err != nil || !strings.HasPrefix(h, "pbkdf2_sha256$") {
		t.Fatalf("HashPassword: %v %q", err, h)
	}
	t.Setenv("ADMIN_PASSWORD_HASH", h)
	if !CheckCredentials("admin", "Hashed-Admin-Pass-2026!") {
		t.Fatal("valid PBKDF2-SHA256 password rejected")
	}
	if CheckCredentials("admin", "Str0ng-Env-Pass!") {
		t.Fatal("plaintext env password must not work when ADMIN_PASSWORD_HASH is set")
	}
	if CheckCredentials("admin", "wrong") {
		t.Fatal("wrong password accepted against hash")
	}
}

func TestLoginLimiter(t *testing.T) {
	lim := NewLoginLimiter(3, 60*time.Second)
	now := time.Now()
	lim.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if ok, _ := lim.Check("203.0.113.5"); !ok {
			t.Fatalf("attempt %d prematurely blocked", i)
		}
		lim.RecordFailure("203.0.113.5")
	}
	if ok, retry := lim.Check("203.0.113.5"); ok || retry < 1 {
		t.Fatalf("expected 4th attempt blocked with retry>0, got ok=%v retry=%d", ok, retry)
	}
	// Different IP unaffected
	if ok, _ := lim.Check("203.0.113.6"); !ok {
		t.Fatal("other IP should not be blocked")
	}
	// Window expiry clears block
	now = now.Add(61 * time.Second)
	if ok, _ := lim.Check("203.0.113.5"); !ok {
		t.Fatal("block did not expire after window")
	}
	// Reset clears failures
	lim.RecordFailure("203.0.113.5")
	lim.Reset("203.0.113.5")
	if ok, _ := lim.Check("203.0.113.5"); !ok {
		t.Fatal("reset did not clear failures")
	}
}

func TestSessionCookieRoundTripAndFlags(t *testing.T) {
	m := newManager()
	w := httptest.NewRecorder()
	csrf := m.Login(w)
	res := w.Result()
	cookies := res.Cookies()
	if len(cookies) != 1 {
		t.Fatal("expected one cookie")
	}
	c := cookies[0]
	if c.Name != CookieName || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.MaxAge <= 0 {
		t.Fatalf("bad cookie flags: %+v", c)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(c)
	s, ok := m.Session(r)
	if !ok || s.CSRF != csrf || s.CSRF == "" {
		t.Fatal("session not recognised")
	}
	// Tampering with the payload or signature is rejected.
	for _, v := range []string{c.Value + "x", "x" + c.Value, strings.Replace(c.Value, ".", ".9", 1), "", "a.b.c"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(&http.Cookie{Name: CookieName, Value: v})
		if _, ok := m.Session(r); ok {
			t.Fatalf("tampered cookie %q accepted", v)
		}
	}
	// Another key does not validate it.
	other := New([]byte(strings.Repeat("z", 64)), false)
	if _, ok := other.Session(r); ok {
		t.Fatal("foreign key accepted")
	}
}

func TestSecureFlag(t *testing.T) {
	m := New([]byte(strings.Repeat("k", 64)), true)
	w := httptest.NewRecorder()
	m.Login(w)
	if !w.Result().Cookies()[0].Secure {
		t.Fatal("secure flag missing")
	}
}

func TestExpiryIdleTimeoutAndPersistentLogout(t *testing.T) {
	dir := t.TempDir()
	revFile := filepath.Join(dir, "session.key.revoked")
	key := []byte(strings.Repeat("k", 64))
	m := New(key, false)
	if err := m.SetRevokedFile(revFile); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.now = func() time.Time { return now }
	w := httptest.NewRecorder()
	m.Login(w)
	c := w.Result().Cookies()[0]
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(c)
	s, ok := m.Session(r)
	if !ok {
		t.Fatal("no session")
	}

	// Idle timeout after > IdleTTL revokes session even before absolute TTL.
	m.now = func() time.Time { return now.Add(IdleTTL + time.Minute) }
	if _, ok := m.Session(r); ok {
		t.Fatal("idle session accepted")
	}

	// Fresh session + absolute expiry check + persistent logout across restart.
	m.now = func() time.Time { return now }
	w2 := httptest.NewRecorder()
	m.Login(w2)
	c2 := w2.Result().Cookies()[0]
	r2 := httptest.NewRequest("GET", "/", nil)
	r2.AddCookie(c2)
	s2, ok := m.Session(r2)
	if !ok || s2.ID == s.ID {
		t.Fatal("second session failed")
	}
	m.now = func() time.Time { return now.Add(TTL + time.Second) }
	if _, ok := m.Session(r2); ok {
		t.Fatal("expired session accepted")
	}
	m.now = func() time.Time { return now }
	lw := httptest.NewRecorder()
	m.Logout(lw, s2)
	if _, ok := m.Session(r2); ok {
		t.Fatal("revoked session accepted")
	}
	if lc := lw.Result().Cookies(); len(lc) != 1 || lc[0].MaxAge >= 0 {
		t.Fatal("logout did not clear cookie")
	}

	// Simulate process restart with same session key + revocation store file.
	restarted := New(key, false)
	restarted.now = func() time.Time { return now }
	if err := restarted.SetRevokedFile(revFile); err != nil {
		t.Fatal(err)
	}
	if _, ok := restarted.Session(r2); ok {
		t.Fatal("logged-out session was accepted after restart")
	}
}

func TestCSRF(t *testing.T) {
	m := newManager()
	w := httptest.NewRecorder()
	token := m.Login(w)
	c := w.Result().Cookies()[0]
	mk := func(h, form string) *http.Request {
		r := httptest.NewRequest("POST", "/x", strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if h != "" {
			r.Header.Set("X-CSRF-Token", h)
		}
		r.AddCookie(c)
		return r
	}
	r := mk(token, "")
	s, _ := m.Session(r)
	if !m.CheckCSRF(r, s) {
		t.Fatal("header token rejected")
	}
	r = mk("", "csrf_token="+token)
	if !m.CheckCSRF(r, s) {
		t.Fatal("form token rejected")
	}
	for _, bad := range []string{"", "nope", token + "x"} {
		r = mk(bad, "")
		if m.CheckCSRF(r, s) {
			t.Fatalf("bad token %q accepted", bad)
		}
	}
	// Token of another session is not valid for this one.
	w2 := httptest.NewRecorder()
	other := m.Login(w2)
	if other == token || m.CheckCSRF(mk(other, ""), s) {
		t.Fatal("cross-session token accepted")
	}
}

func TestSameOrigin(t *testing.T) {
	m := newManager()
	r := httptest.NewRequest("POST", "http://dash.local:8080/x", nil)
	r.Host = "dash.local:8080"
	if m.SameOrigin(r) {
		t.Fatal("missing origin accepted")
	}
	r.Header.Set("Origin", "http://evil.test")
	if m.SameOrigin(r) {
		t.Fatal("evil origin accepted")
	}
	r.Header.Set("Origin", "https://dash.local:8080")
	if m.SameOrigin(r) {
		t.Fatal("scheme mismatch accepted")
	}
	r.Header.Set("Origin", "http://dash.local:8080")
	if !m.SameOrigin(r) {
		t.Fatal("same origin rejected")
	}
	r.Header.Set("Origin", "null")
	if m.SameOrigin(r) {
		t.Fatal("null origin accepted")
	}
}

func TestLoadOrCreateKey(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "session.key")
	k1, err := LoadOrCreateKey(p)
	if err != nil || len(k1) < 32 {
		t.Fatalf("create: %v", err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %o", st.Mode().Perm())
		}
	}
	k2, err := LoadOrCreateKey(p)
	if err != nil || string(k1) != string(k2) {
		t.Fatal("key not stable")
	}
	if runtime.GOOS != "windows" {
		os.Chmod(p, 0o644)
		if _, err := LoadOrCreateKey(p); err == nil {
			t.Fatal("world-readable key accepted")
		}
	}
	short := filepath.Join(dir, "short")
	os.WriteFile(short, []byte("abc"), 0o600)
	if _, err := LoadOrCreateKey(short); err == nil {
		t.Fatal("short key accepted")
	}
}
