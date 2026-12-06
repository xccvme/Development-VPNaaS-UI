// Package auth implements admin login (PBKDF2-SHA256 hash or env password,
// fail-closed), per-IP login rate limiting, HMAC-signed session cookies with
// idle timeout, persistent logout revocation, CSRF tokens and Origin checks.
package auth

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	CookieName         = "vpnaas_session"
	TTL                = 8 * time.Hour
	IdleTTL            = 60 * time.Minute
	adminUser          = "admin"
	pbkdf2DefaultIters = 600000
	pbkdf2MinIters     = 100000
	maxLoginLimiterIPs = 4096
)

// HashPassword produces an ADMIN_PASSWORD_HASH string using Go stdlib crypto/pbkdf2:
// pbkdf2_sha256$<iterations>$<salt_b64>$<dk_b64>
func HashPassword(pass string) (string, error) {
	if len(pass) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := pbkdf2.Key(sha256.New, pass, salt, pbkdf2DefaultIters, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2_sha256$%d$%s$%s",
		pbkdf2DefaultIters,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPasswordHash verifies pass against pbkdf2_sha256$<iter>$<salt>$<dk>.
func VerifyPasswordHash(pass, encoded string) bool {
	parts := strings.Split(strings.TrimSpace(encoded), "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	iters, err := strconv.Atoi(parts[1])
	if err != nil || iters < pbkdf2MinIters || iters > 5000000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) < 16 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pass, salt, iters, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// CredentialsConfigured reports whether an admin password or password hash is set.
func CredentialsConfigured() bool {
	return strings.TrimSpace(os.Getenv("ADMIN_PASSWORD_HASH")) != "" || os.Getenv("ADMIN_PASSWORD") != ""
}

// ConfiguredUsername returns ADMIN_USERNAME from env or the default "admin".
func ConfiguredUsername() string {
	u := strings.TrimSpace(os.Getenv("ADMIN_USERNAME"))
	if u == "" {
		return adminUser
	}
	return u
}

// CheckCredentials compares in constant time (fail-closed if no password is configured).
func CheckCredentials(user, pass string) bool {
	wantUser := ConfiguredUsername()
	wantHash := strings.TrimSpace(os.Getenv("ADMIN_PASSWORD_HASH"))
	wantPass := os.Getenv("ADMIN_PASSWORD")
	if wantHash == "" && wantPass == "" {
		return false
	}
	u := hmac.Equal([]byte(user), []byte(wantUser))
	var p bool
	if wantHash != "" {
		p = VerifyPasswordHash(pass, wantHash)
	} else {
		p = hmac.Equal([]byte(pass), []byte(wantPass))
	}
	return u && p
}

// LoginLimiter enforces a per-IP sliding-window rate limit on failed logins.
type LoginLimiter struct {
	mu       sync.Mutex
	maxFails int
	window   time.Duration
	now      func() time.Time
	fails    map[string][]time.Time
}

func NewLoginLimiter(maxFails int, window time.Duration) *LoginLimiter {
	if maxFails <= 0 {
		maxFails = 10
	}
	if window <= 0 {
		window = 60 * time.Second
	}
	return &LoginLimiter{
		maxFails: maxFails,
		window:   window,
		now:      time.Now,
		fails:    map[string][]time.Time{},
	}
}

func (l *LoginLimiter) pruneLocked(ip string, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	list := l.fails[ip]
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(l.fails, ip)
		return nil
	}
	l.fails[ip] = kept
	return kept
}

// Check returns (true, 0) when allowed, or (false, retryAfterSeconds) when rate-limited.
func (l *LoginLimiter) Check(ip string) (bool, int) {
	if l == nil {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	kept := l.pruneLocked(ip, now)
	if len(kept) < l.maxFails {
		return true, 0
	}
	retry := int(l.window.Seconds() - now.Sub(kept[0]).Seconds())
	if retry < 1 {
		retry = 1
	}
	return false, retry
}

func (l *LoginLimiter) RecordFailure(ip string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	kept := l.pruneLocked(ip, now)
	if _, exists := l.fails[ip]; !exists && len(l.fails) >= maxLoginLimiterIPs {
		for k := range l.fails {
			l.pruneLocked(k, now)
		}
		for len(l.fails) >= maxLoginLimiterIPs {
			var oldestKey string
			var oldestTime time.Time
			for k, list := range l.fails {
				last := time.Time{}
				if len(list) > 0 {
					last = list[len(list)-1]
				}
				if oldestKey == "" || last.Before(oldestTime) {
					oldestKey = k
					oldestTime = last
				}
			}
			if oldestKey == "" {
				break
			}
			delete(l.fails, oldestKey)
		}
	}
	l.fails[ip] = append(kept, now)
}

func (l *LoginLimiter) Reset(ip string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, ip)
}

type Session struct {
	ID       string
	Username string
	CSRF     string
	Expires  time.Time
}

type Manager struct {
	key         []byte
	secure      bool
	now         func() time.Time
	idleTTL     time.Duration
	revokedFile string
	mu          sync.Mutex
	revoked     map[string]time.Time
	lastSeen    map[string]time.Time
}

func New(key []byte, secure bool) *Manager {
	return &Manager{
		key:      key,
		secure:   secure,
		now:      time.Now,
		idleTTL:  IdleTTL,
		revoked:  map[string]time.Time{},
		lastSeen: map[string]time.Time{},
	}
}

// SetIdleTTL configures the rolling inactivity timeout (0 disables idle expiry).
func (m *Manager) SetIdleTTL(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.idleTTL = d
}

// SetRevokedFile enables persistent logout revocation across restarts (mode 0600).
func (m *Manager) SetRevokedFile(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokedFile = path
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var persisted map[string]int64
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return nil
	}
	now := m.now()
	for id, unixExp := range persisted {
		exp := time.Unix(unixExp, 0)
		if exp.After(now) {
			m.revoked[id] = exp
		}
	}
	return nil
}

func (m *Manager) saveRevokedLocked() {
	if m.revokedFile == "" {
		return
	}
	now := m.now()
	out := make(map[string]int64, len(m.revoked))
	for id, exp := range m.revoked {
		if exp.After(now) {
			out[id] = exp.Unix()
		}
	}
	data, err := json.Marshal(out)
	if err != nil {
		return
	}
	dir := filepath.Dir(m.revokedFile)
	tmp, err := os.CreateTemp(dir, ".revoked-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmpName)
		return
	}
	_ = os.Chmod(tmpName, 0o600)
	if err := os.Rename(tmpName, m.revokedFile); err != nil {
		_ = os.Remove(tmpName)
	}
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (m *Manager) sign(payload string) string {
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// csrfFor derives the CSRF token from the session id so it needs no storage.
func (m *Manager) csrfFor(id string) string {
	return m.sign("csrf|" + id)
}

// Login issues a new session cookie for the configured admin user and returns its CSRF token.
func (m *Manager) Login(w http.ResponseWriter) string {
	return m.LoginAs(w, ConfiguredUsername())
}

// LoginAs issues a new HMAC-signed session cookie carrying the authenticated console username.
func (m *Manager) LoginAs(w http.ResponseWriter, username string) string {
	username = strings.TrimSpace(username)
	if username == "" {
		username = ConfiguredUsername()
	}
	id := randomToken(24)
	now := m.now()
	exp := now.Add(TTL).Unix()
	userEnc := base64.RawURLEncoding.EncodeToString([]byte(username))
	payload := id + "." + strconv.FormatInt(exp, 10) + "." + userEnc
	m.mu.Lock()
	m.lastSeen[id] = now
	m.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: payload + "." + m.sign("session|"+payload), Path: "/",
		MaxAge: int(TTL.Seconds()), HttpOnly: true, Secure: m.secure, SameSite: http.SameSiteStrictMode,
	})
	return m.csrfFor(id)
}

func (m *Manager) Session(r *http.Request) (Session, bool) {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return Session{}, false
	}
	parts := strings.Split(c.Value, ".")
	var id, expStr, sig, username string
	switch len(parts) {
	case 4:
		id, expStr, sig = parts[0], parts[1], parts[3]
		if id == "" {
			return Session{}, false
		}
		payload := parts[0] + "." + parts[1] + "." + parts[2]
		if !hmac.Equal([]byte(sig), []byte(m.sign("session|"+payload))) {
			return Session{}, false
		}
		ub, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || len(ub) == 0 {
			return Session{}, false
		}
		username = string(ub)
	case 3:
		// Backward compatibility for legacy 3-part cookies.
		id, expStr, sig = parts[0], parts[1], parts[2]
		if id == "" {
			return Session{}, false
		}
		payload := parts[0] + "." + parts[1]
		if !hmac.Equal([]byte(sig), []byte(m.sign("session|"+payload))) {
			return Session{}, false
		}
		username = ConfiguredUsername()
	default:
		return Session{}, false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	now := m.now()
	if err != nil || now.Unix() >= exp {
		return Session{}, false
	}
	m.mu.Lock()
	_, gone := m.revoked[id]
	if !gone && m.idleTTL > 0 {
		if seen, ok := m.lastSeen[id]; ok && now.Sub(seen) > m.idleTTL {
			delete(m.lastSeen, id)
			m.revoked[id] = time.Unix(exp, 0)
			m.saveRevokedLocked()
			gone = true
		} else {
			m.lastSeen[id] = now
		}
	}
	m.mu.Unlock()
	if gone {
		return Session{}, false
	}
	return Session{ID: id, Username: username, CSRF: m.csrfFor(id), Expires: time.Unix(exp, 0)}, true
}

// Logout revokes the session server-side (and persists revocation if configured) and clears the cookie.
func (m *Manager) Logout(w http.ResponseWriter, s Session) {
	m.mu.Lock()
	now := m.now()
	for id, exp := range m.revoked {
		if now.After(exp) {
			delete(m.revoked, id)
		}
	}
	for id, seen := range m.lastSeen {
		if m.idleTTL > 0 && now.Sub(seen) > m.idleTTL {
			delete(m.lastSeen, id)
		}
	}
	delete(m.lastSeen, s.ID)
	m.revoked[s.ID] = s.Expires
	m.saveRevokedLocked()
	m.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: m.secure, SameSite: http.SameSiteStrictMode})
}

// CheckCSRF accepts the token from X-CSRF-Token (HTMX) or csrf_token form field.
func (m *Manager) CheckCSRF(r *http.Request, s Session) bool {
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.PostFormValue("csrf_token")
	}
	return token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.CSRF)) == 1
}

// SameOrigin requires an Origin header equal to scheme://Host of this request.
func (m *Manager) SameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	want := scheme + "://" + r.Host
	return origin != "" && subtle.ConstantTimeCompare([]byte(origin), []byte(want)) == 1
}

// LoadOrCreateKey reads a hex session key (mode 0600) or creates one atomically.
func LoadOrCreateKey(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		k := make([]byte, 48)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		_, werr := f.WriteString(hex.EncodeToString(k) + "\n")
		cerr := f.Close()
		if werr != nil || cerr != nil {
			return nil, errors.Join(werr, cerr)
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("session key %s must not be group/world accessible (mode %o)", path, st.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k := strings.TrimSpace(string(raw))
	if len(k) < 64 {
		return nil, fmt.Errorf("session key %s too short", path)
	}
	return []byte(k), nil
}
