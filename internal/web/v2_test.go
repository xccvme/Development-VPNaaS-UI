package web

import (
	"net/url"
	"strings"
	"testing"
)

var hx = map[string]string{"HX-Request": "true"}

func TestV2MultiSiteIncrementalPeeringAndVendorDownloads(t *testing.T) {
	e := setup(t)
	e.login()

	// Legacy /koneksi redirects cleanly to /sites
	res, _ := e.do("GET", "/koneksi", nil, nil)
	if res.StatusCode != 303 || res.Header.Get("Location") != "/sites" {
		t.Fatalf("/koneksi redirect: %d %s", res.StatusCode, res.Header.Get("Location"))
	}

	// Empty state
	res, body := e.do("GET", "/sites", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "Site-to-Site (S2S)") || !strings.Contains(body, "Belum ada Site S2S") {
		t.Fatalf("/sites empty: %d", res.StatusCode)
	}
	if strings.Contains(body, "VPN Hub") || strings.Contains(body, "Direct (lama)") {
		t.Fatalf("legacy UI wording leaked into /sites")
	}

	// Step 1: First site form shows Site-A onboarding note (1 site first, no 2-site requirement)
	_, firstForm := e.do("GET", "/sites/baru", nil, hx)
	if !strings.Contains(firstForm, "Site pertama (Site-A)") {
		t.Fatalf("first site form missing onboarding note: %s", firstForm)
	}

	// Create Site-A first -> transitions directly to Step 4 AWS-style Download Configuration
	res, body = e.do("POST", "/sites", url.Values{
		"name": {"site-a"}, "subnets": {"192.168.10.0/24"},
		"allow_vpc": {"0", "on"}, "nat": {"0", "on"}, "encap": {"0", "on"}, "enabled": {"on"},
	}, e.safe())
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("HX-Trigger"), "vpnaas:changed") || strings.Contains(res.Header.Get("HX-Trigger"), "vpnaas:close") {
		t.Fatalf("create site-a: %d trig=%q body=%s", res.StatusCode, res.Header.Get("HX-Trigger"), body)
	}
	for _, want := range []string{"Site Ready", "site-a", "data-aws-download", "strongSwan", "6.1.0", "Profile JSON", "/unduh/sites/21/swanctl", "/unduh/sites/21/json"} {
		if !strings.Contains(body, want) {
			t.Errorf("create site-a step 4 missing %q", want)
		}
	}
	siteAID := int(e.api.sites[0]["id"].(float64))
	e.api.sites[0]["ike_id"] = "site-a@vpnaas"
	e.api.sites[0]["hub_local_ts"] = "10.10.7.0/24"
	e.api.sites[0]["status"] = "active"
	e.api.sites[0]["online"] = true
	e.api.sites[0]["connection_state"] = "online"
	e.api.sites[0]["last_connected_at"] = "2026-11-26T12:00:00Z"

	// Step 2: Open create form for Site-B — must show Site-A + subnet + Online badge as peer checkbox!
	_, form := e.do("GET", "/sites/baru", nil, hx)
	if !strings.Contains(form, `name="peer_sites"`) || !strings.Contains(form, "site-a") || !strings.Contains(form, "192.168.10.0/24") || !strings.Contains(form, "Online") {
		t.Fatalf("site-b create form missing site-a peer checkbox/status: %s", form)
	}

	// Create Site-B peered with Site-A
	res, _ = e.do("POST", "/sites", url.Values{
		"name": {"site-b"}, "subnets": {"192.168.20.0/24"},
		"allow_vpc": {"0", "on"}, "nat": {"0", "on"}, "encap": {"0", "on"},
		"peer_sites": {"21"}, "enabled": {"on"},
	}, e.safe())
	if res.StatusCode != 200 {
		t.Fatalf("create site-b: %d", res.StatusCode)
	}
	last := e.api.bodies[len(e.api.bodies)-1]
	peers, _ := last["peer_sites"].([]any)
	if len(peers) != 1 || int(peers[0].(float64)) != siteAID {
		t.Fatalf("site-b peer_sites body: %#v", last)
	}

	// Table shows Site-A Online + last_connected_at, Site-B Offline + Belum pernah terkoneksi, and peering pills
	e.api.sites[0]["peer_sites"] = []any{float64(siteAID + 1)}
	e.api.sites[1]["peer_sites"] = []any{float64(siteAID)}
	e.api.sites[1]["hub_local_ts"] = "10.10.7.0/24,192.168.10.0/24"
	e.api.sites[1]["status"] = "down"
	e.api.sites[1]["online"] = false
	_, table := e.do("GET", "/sites/tabel", nil, hx)
	for _, want := range []string{"site-a", "site-b", "Online", "Offline", "2026-11-26T12:00:00Z", "Belum pernah terkoneksi", "⇄ site-a", "⇄ site-b", "Remote TS: 10.10.7.0/24,192.168.10.0/24"} {
		if !strings.Contains(table, want) {
			t.Errorf("/sites/tabel missing %q", want)
		}
	}

	// Detail Site modal & AWS-style Download Configuration modal (strongSwan default + legacy + Profile JSON + Root CA)
	_, cfgModal := e.do("GET", "/sites/21/configure", nil, hx)
	for _, want := range []string{"Detail Site: site-a", "Edit &amp; Peering", `hx-get="/sites/21/ubah"`, "192.0.2.10", "2026-11-26T12:00:00Z", "/unduh/sites/21/swanctl", "strongSwan (.conf)", "/unduh/sites/21/json", "Profile JSON (.json)", `hx-get="/sites/21/download"`, "Download Configuration", "/unduh/pki/ca.crt"} {
		if !strings.Contains(cfgModal, want) {
			t.Errorf("detail site modal missing %q", want)
		}
	}
	for _, removed := range []string{"MikroTik", "FortiGate", "Cisco", "Linux Auto-Setup"} {
		if strings.Contains(cfgModal, removed) {
			t.Errorf("detail site modal should not show %q", removed)
		}
	}
	_, dlModal := e.do("GET", "/sites/21/download", nil, hx)
	for _, want := range []string{"Download Configuration", "site-a", "data-aws-download", "strongSwan", "6.1.0", "Profile JSON", "IKEv2", "/unduh/sites/21/swanctl", "/unduh/sites/21/json", "/unduh/pki/ca.crt"} {
		if !strings.Contains(dlModal, want) {
			t.Errorf("download config modal missing %q", want)
		}
	}
	for _, vendor := range []string{"swanctl", "ipsec_conf", "generic"} {
		res, body := e.do("GET", "/unduh/sites/21/"+vendor, nil, nil)
		if res.StatusCode != 200 || !strings.Contains(body, "vendor="+vendor) || res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("download vendor %s: %d %q", vendor, res.StatusCode, body)
		}
	}
	res, jsonBody := e.do("GET", "/unduh/sites/21/json", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Type"), "application/json") || !strings.Contains(jsonBody, "vpnaas-s2s-profile/v1") || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("download vendor json: %d ct=%q body=%q", res.StatusCode, res.Header.Get("Content-Type"), jsonBody)
	}

	// Connect / Disconnect actions
	res, body = e.do("POST", "/sites/21/connect", nil, e.safe())
	if res.StatusCode != 200 || !strings.Contains(body, "Connect site #21 berhasil") {
		t.Fatalf("site connect: %d %s", res.StatusCode, body)
	}
}

func TestV2C2SSelectiveSiteAccessProfilesAndDisconnect(t *testing.T) {
	e := setup(t)
	e.login()

	// Mode 0: When 0 S2S sites exist, C2S form shows clear VPC/NAT-only guidance!
	_, formNoSites := e.do("GET", "/akun/baru", nil, hx)
	if !strings.Contains(formNoSites, "Belum ada Site S2S terdaftar") || !strings.Contains(formNoSites, `name="allow_vpc"`) {
		t.Fatalf("0-site user form missing VPC guidance: %s", formNoSites)
	}

	e.api.sites = []map[string]any{
		{"id": 10.0, "name": "site-jkt", "subnets": "192.168.10.0/24", "enabled": true, "status": "active", "online": true},
		{"id": 11.0, "name": "site-sby", "subnets": "192.168.20.0/24", "enabled": true, "status": "down", "online": false},
	}
	e.api.groups = []map[string]any{
		{"id": 30.0, "name": "ops-team", "allowed_cidrs": []any{"10.10.7.0/24"}, "allowed_sites": []any{10.0}, "enabled": true},
	}

	// Create user form shows mutual choice: Select Access Target vs Access Target by C2S Group
	_, form := e.do("GET", "/akun/baru", nil, hx)
	for _, want := range []string{"Access &amp; Group", `name="access_mode"`, "Select Access Target", "Access Target by C2S Group", `name="allow_vpc"`, `name="allow_all_sites"`, "10.10.7.0/24", "site-jkt", "site-sby", "Online", "Offline", `name="allowed_sites"`, "ops-team", "Site: site-jkt", `name="groups"`} {
		if !strings.Contains(form, want) {
			t.Errorf("user form missing %q", want)
		}
	}

	// Create C2S user with Access Target by C2S Group (clears direct allow_vpc/allowed_sites/allowed_cidrs)
	resGrp, _ := e.do("POST", "/akun", url.Values{
		"username": {"grp-user"}, "password": {"Secret-123"},
		"access_mode": {"group"},
		"allow_vpc_present": {"1"}, "vpc_cidr": {"10.10.7.0/24"}, "allow_vpc": {"0", "on"},
		"allow_all_sites_present": {"1"}, "allow_all_sites": {"0"},
		"allowed_sites_present": {"1"}, "allowed_sites": {"11"},
		"groups_present": {"1"}, "groups": {"30"},
		"enabled": {"on"},
	}, e.safe())
	if resGrp.StatusCode != 200 {
		t.Fatalf("create group-based user: %d", resGrp.StatusCode)
	}
	grpBody := e.api.bodies[len(e.api.bodies)-1]
	if grpBody["allow_vpc"] != false || grpBody["allow_all_sites"] != false {
		t.Fatalf("group-based user must clear direct flags: %#v", grpBody)
	}
	if gs, _ := grpBody["groups"].([]any); len(gs) != 1 || int(gs[0].(float64)) != 30 {
		t.Fatalf("group-based user expected groups=[30], got %#v", grpBody)
	}
	// Editing that group-based user opens with access_mode="group" pre-selected
	_, grpEditForm := e.do("GET", "/akun/21/ubah", nil, hx)
	if !strings.Contains(grpEditForm, `name="access_mode" value="group" checked`) {
		t.Errorf("group-based user edit form must pre-select access_mode=group: %s", grpEditForm)
	}

	// Create C2S user with ONLY site-jkt (Select Access Target, unchecking allow_vpc & allow_all_sites)
	res, _ := e.do("POST", "/akun", url.Values{
		"username": {"field-jkt"}, "password": {"Secret-123"},
		"access_mode": {"direct"},
		"allow_vpc_present": {"1"}, "vpc_cidr": {"10.10.7.0/24"}, "allow_vpc": {"0"},
		"allow_all_sites_present": {"1"}, "allow_all_sites": {"0"},
		"allowed_cidrs": {""}, "allowed_sites_present": {"1"}, "allowed_sites": {"10"},
		"enabled": {"on"},
	}, e.safe())
	if res.StatusCode != 200 {
		t.Fatalf("create site-only user: %d", res.StatusCode)
	}
	last := e.api.bodies[len(e.api.bodies)-1]
	if last["allow_vpc"] != false || last["allow_all_sites"] != false {
		t.Fatalf("expected allow_vpc=false & allow_all_sites=false, got %#v", last)
	}
	asites, _ := last["allowed_sites"].([]any)
	if len(asites) != 1 || int(asites[0].(float64)) != 10 {
		t.Fatalf("expected allowed_sites=[10], got %#v", last)
	}

	// Edit that site-only user (ID 22) -> enable VPC + ALL SITES ("semuanya site + VPC")!
	_, editForm := e.do("GET", "/akun/22/ubah", nil, hx)
	if strings.Contains(editForm, `name="allow_vpc" value="on" checked`) {
		t.Errorf("site-only user edit form must NOT pre-check allow_vpc")
	}
	res, _ = e.do("PUT", "/akun/22", url.Values{
		"username": {"field-jkt"},
		"access_mode": {"direct"},
		"allow_vpc_present": {"1"}, "vpc_cidr": {"10.10.7.0/24"}, "allow_vpc": {"0", "on"},
		"allow_all_sites_present": {"1"}, "allow_all_sites": {"0", "on"},
		"allowed_cidrs": {""}, "allowed_sites_present": {"1"},
		"enabled": {"on"},
	}, e.safe())
	if res.StatusCode != 200 {
		t.Fatalf("edit user destinations: %d", res.StatusCode)
	}
	last = e.api.bodies[len(e.api.bodies)-1]
	if last["allow_vpc"] != true || last["allow_all_sites"] != true {
		t.Fatalf("edited destinations mismatch: %#v", last)
	}

	// Detail Account modal (includes Edit Account + Reset Password + Credentials Vault + 3 platform downloads + manual/json)
	_, uCfg := e.do("GET", "/akun/3/configure", nil, hx)
	for _, want := range []string{
		"Detail Account: poc-client", "Edit Account", `hx-get="/akun/3/ubah"`, "Reset Password", `hx-get="/akun/3/password"`, "192.0.2.10",
		"Credentials Vault", `data-vault-url="/akun/3/vault"`, `data-vault-toggle`, "••••••••",
		"/unduh/akun/3/apple.mobileconfig", "iOS / macOS (.mobileconfig)",
		"/unduh/akun/3/android.sswan", "Android / strongSwan (.sswan)",
		"/unduh/akun/3/windows.ps1", "Windows PowerShell (.ps1)",
		"/unduh/akun/3/manual.conf", "/unduh/akun/3/profil.json", "/unduh/akun/3/vpnaas-ca.crt",
	} {
		if !strings.Contains(uCfg, want) {
			t.Errorf("detail akun modal missing %q", want)
		}
	}
	// Initial Detail Account HTML must NEVER leak plaintext password before vault reveal
	if strings.Contains(uCfg, "DO-NOT-EXPORT") {
		t.Errorf("detail akun modal leaked password in initial HTML")
	}
	// Vault endpoint returns only username/password/auth_method with no-store
	vRes, vBody := e.do("GET", "/akun/3/vault", nil, nil)
	if vRes.StatusCode != 200 || vRes.Header.Get("Cache-Control") != "no-store" || !strings.Contains(vBody, `"username":"poc-client"`) || !strings.Contains(vBody, `"password":"DO-NOT-EXPORT"`) || strings.Contains(vBody, "ca_certificate") {
		t.Fatalf("vault endpoint mismatch: %d %q", vRes.StatusCode, vBody)
	}
	// Password/PSK eye icons present on Login (logged out), Create Account C2S, Reset Password, and Add Site S2S
	eLoggedOut := setup(t)
	_, loginHTML := eLoggedOut.do("GET", "/login", nil, nil)
	if !strings.Contains(loginHTML, `data-pw-toggle`) || !strings.Contains(loginHTML, `class="pw-field"`) {
		t.Errorf("/login missing password eye toggle")
	}
	if unauthVault, _ := eLoggedOut.do("GET", "/akun/3/vault", nil, nil); unauthVault.StatusCode != 401 {
		t.Errorf("unauthenticated /akun/3/vault expected 401, got %d", unauthVault.StatusCode)
	}
	for _, ep := range []string{"/akun/baru", "/akun/3/ubah", "/akun/3/password", "/sites/baru"} {
		_, html := e.do("GET", ep, nil, hx)
		if !strings.Contains(html, `data-pw-toggle`) || !strings.Contains(html, `class="pw-field"`) {
			t.Errorf("%s missing password eye toggle", ep)
		}
	}
	res, body := e.do("GET", "/unduh/akun/3/manual.conf", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "[GATEWAY_SERVER]") || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("manual.conf: %d %q", res.StatusCode, body)
	}
	res, body = e.do("GET", "/unduh/akun/3/apple.mobileconfig", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "<plist>") || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("mobileconfig: %d %q", res.StatusCode, body)
	}
	res, body = e.do("GET", "/unduh/akun/3/android.sswan", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, `"uuid"`) {
		t.Fatalf("sswan: %d %q", res.StatusCode, body)
	}

	// Explicit session disconnect (all + single IKE SA)
	res, body = e.do("POST", "/akun/3/disconnect", nil, e.safe())
	if res.StatusCode != 200 || !strings.Contains(body, "Sesi aktif akun #3 diputus") {
		t.Fatalf("disconnect all: %d %s", res.StatusCode, body)
	}
	res, _ = e.do("POST", "/akun/3/sesi/13/disconnect", nil, e.safe())
	if res.StatusCode != 200 || !strings.Contains(strings.Join(e.api.calls, ","), "POST users/3/sessions/13/disconnect") {
		t.Fatalf("disconnect single: %d %v", res.StatusCode, e.api.calls)
	}
}

func TestV2GroupsRoutingPKITokensAndDiagnostics(t *testing.T) {
	e := setup(t)
	e.login()

	// Groups
	res, body := e.do("GET", "/grup", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "C2S Groups") {
		t.Fatalf("/grup: %d", res.StatusCode)
	}
	res, _ = e.do("POST", "/grup", url.Values{"name": {"devops"}, "allowed_cidrs": {"10.10.7.0/24"}, "enabled": {"on"}}, e.safe())
	if res.StatusCode != 200 || len(e.api.groups) != 1 {
		t.Fatalf("create group: %d %v", res.StatusCode, e.api.groups)
	}

	// Routing: Add -> Edit (gateway/metric/description -> site_id) -> Delete
	res, body = e.do("GET", "/routing", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "Static Routing") {
		t.Fatalf("/routing: %d", res.StatusCode)
	}
	res, _ = e.do("POST", "/routing", url.Values{"name": {"to-db"}, "destination_cidr": {"10.120.0.0/24"}, "gateway": {"10.10.7.1"}, "metric": {"100"}, "description": {"db lan"}, "enabled": {"on"}}, e.safe())
	if res.StatusCode != 200 || len(e.api.routes) != 1 {
		t.Fatalf("create route: %d %v", res.StatusCode, e.api.routes)
	}
	_, editRt := e.do("GET", "/routing/22/ubah", nil, hx)
	if !strings.Contains(editRt, `value="to-db"`) || !strings.Contains(editRt, `value="10.10.7.1"`) || !strings.Contains(editRt, `value="db lan"`) {
		t.Fatalf("route edit form not prefilled: %s", editRt)
	}
	res, _ = e.do("PUT", "/routing/22", url.Values{"name": {"to-db"}, "destination_cidr": {"10.120.0.0/24"}, "gateway": {""}, "interface": {"ens8"}, "metric": {"50"}, "description": {""}, "enabled": {"on"}}, e.safe())
	if res.StatusCode != 200 {
		t.Fatalf("edit route: %d", res.StatusCode)
	}
	lastRt := e.api.bodies[len(e.api.bodies)-1]
	if lastRt["gateway"] != nil || lastRt["interface"] != "ens8" || lastRt["metric"] != 50.0 || lastRt["description"] != "" {
		t.Fatalf("route edit body mismatch: %#v", lastRt)
	}
	_, delModal := e.do("GET", "/routing/22/hapus", nil, hx)
	if !strings.Contains(delModal, `hx-delete="/routing/22"`) || !strings.Contains(delModal, "to-db") {
		t.Fatalf("route delete confirm modal: %s", delModal)
	}
	res, _ = e.do("DELETE", "/routing/22", nil, e.safe())
	if res.StatusCode != 200 || len(e.api.routes) != 0 {
		t.Fatalf("delete route: %d %v", res.StatusCode, e.api.routes)
	}

	// PKI
	res, body = e.do("GET", "/pki", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "VPNaaS Root CA") || !strings.Contains(body, "Rotate Server Cert") {
		t.Fatalf("/pki: %d", res.StatusCode)
	}
	res, _ = e.do("POST", "/pki/certs", url.Values{"name": {"alice-cert"}, "target_type": {"user"}, "validity_days": {"365"}}, e.safe())
	if res.StatusCode != 200 || len(e.api.certs) != 1 {
		t.Fatalf("issue cert: %d", res.StatusCode)
	}
	// Issue No Expiration cert (validity_days ignored when no_expiration=on)
	res, _ = e.do("POST", "/pki/certs", url.Values{"name": {"perm-site"}, "target_type": {"site"}, "no_expiration": {"0", "on"}, "validity_days": {""}}, e.safe())
	if res.StatusCode != 200 || len(e.api.certs) != 2 {
		t.Fatalf("issue no-expiration cert: %d", res.StatusCode)
	}
	_, pkiTbl := e.do("GET", "/pki/tabel", nil, hx)
	if !strings.Contains(pkiTbl, "No Expiration") {
		t.Fatalf("pki table missing No Expiration label: %s", pkiTbl)
	}
	res, body = e.do("GET", "/unduh/pki/ca.crt", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "BEGIN CERTIFICATE") {
		t.Fatalf("ca.crt: %d", res.StatusCode)
	}
	res, body = e.do("GET", "/unduh/pki/ca.pem", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "BEGIN CERTIFICATE") {
		t.Fatalf("ca.pem: %d", res.StatusCode)
	}
	res, body = e.do("GET", "/unduh/pki/certs/23/cert.crt", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "BEGIN CERTIFICATE") {
		t.Fatalf("cert.crt: %d", res.StatusCode)
	}
	res, _ = e.do("GET", "/unduh/pki/certs/23/key.key", nil, nil)
	if res.StatusCode != 403 {
		t.Fatalf("plaintext key.key must be blocked with 403, got %d", res.StatusCode)
	}
	res, _ = e.do("GET", "/unduh/pki/certs/23/bundle.json", nil, nil)
	if res.StatusCode != 403 {
		t.Fatalf("plaintext bundle.json must be blocked with 403, got %d", res.StatusCode)
	}
	// Empty .p12 passphrase rejected with 422; valid passphrase via X-P12-Passphrase header or POST modal succeeds
	res, _ = e.do("GET", "/unduh/pki/certs/23/bundle.p12", nil, nil)
	if res.StatusCode != 422 {
		t.Fatalf("bundle.p12 without passphrase expected 422, got %d", res.StatusCode)
	}
	res, body = e.do("GET", "/unduh/pki/certs/23/bundle.p12", nil, map[string]string{"X-P12-Passphrase": "StrongP12Pass!"})
	if res.StatusCode != 200 || body != "PK12DATA" {
		t.Fatalf("bundle.p12 with header: %d %q", res.StatusCode, body)
	}
	_, p12Modal := e.do("GET", "/pki/certs/23/p12-modal", nil, hx)
	if !strings.Contains(p12Modal, `action="/unduh/pki/certs/23/bundle.p12"`) || !strings.Contains(p12Modal, `name="passphrase"`) {
		t.Fatalf("p12 modal missing form: %s", p12Modal)
	}
	res, body = e.do("POST", "/unduh/pki/certs/23/bundle.p12", url.Values{"csrf_token": {e.csrf}, "passphrase": {"StrongP12Pass!"}}, map[string]string{"Origin": e.srv.URL})
	if res.StatusCode != 200 || body != "PK12DATA" {
		t.Fatalf("POST bundle.p12: %d %q", res.StatusCode, body)
	}
	// Sign CSR modal & submit (D2)
	_, csrForm := e.do("GET", "/pki/csr", nil, hx)
	if !strings.Contains(csrForm, `hx-post="/pki/csr"`) || !strings.Contains(csrForm, `name="csr_pem"`) {
		t.Fatalf("CSR form missing fields: %s", csrForm)
	}
	res, _ = e.do("POST", "/pki/csr", url.Values{"name": {"bob-csr"}, "target_type": {"user"}, "validity_days": {"365"}, "csr_pem": {"-----BEGIN CERTIFICATE REQUEST-----\nQ1NS\n-----END CERTIFICATE REQUEST-----"}}, e.safe())
	if res.StatusCode != 200 || len(e.api.certs) != 3 {
		t.Fatalf("sign CSR: %d %d", res.StatusCode, len(e.api.certs))
	}
	// Revoked cert hides Private Key and .p12 in /pki/tabel
	res, body = e.do("POST", "/pki/certs/23/revoke", nil, e.safe())
	if res.StatusCode != 200 || strings.Contains(body, "/unduh/pki/certs/23/key.key") || strings.Contains(body, "/pki/certs/23/p12-modal") {
		t.Fatalf("revoked cert must hide key/p12 actions: %d", res.StatusCode)
	}
	res, body = e.do("POST", "/pki/server/rotate", nil, e.safe())
	if res.StatusCode != 200 || !strings.Contains(body, "berhasil dirotasi") {
		t.Fatalf("rotate: %d", res.StatusCode)
	}

	// Tokens
	res, body = e.do("GET", "/tokens", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "Token API") {
		t.Fatalf("/tokens: %d", res.StatusCode)
	}
	res, body = e.do("POST", "/tokens", url.Values{"name": {"portal-prod"}, "role": {"operator"}, "expires_days": {"90"}}, e.safe())
	if res.StatusCode != 200 || !strings.Contains(body, "vpnaas_test_SECRET_ONCE") {
		t.Fatalf("create token: %d %s", res.StatusCode, body)
	}

	// Enhanced Status + Diagnostics + Logs + honest FIPS 140-3 platform badge
	res, body = e.do("GET", "/status", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "READY") || !strings.Contains(body, "id-jkt-1") || !strings.Contains(body, "[REDACTED]") || !strings.Contains(body, "COMPAT / NON-FIPS") {
		t.Fatalf("/status v2: %d", res.StatusCode)
	}
	res, body = e.do("POST", "/status/diagnostics", url.Values{"target": {"192.168.10.50"}, "source_user_id": {"3"}}, e.safe())
	if res.StatusCode != 200 || !strings.Contains(body, "site-n-1") {
		t.Fatalf("diagnostics: %d %s", res.StatusCode, body)
	}
	res, body = e.do("GET", "/status/logs?source=api", nil, hx)
	if res.StatusCode != 200 || !strings.Contains(body, "[REDACTED]") {
		t.Fatalf("logs: %d %s", res.StatusCode, body)
	}
}

func TestAuditRegressionCertFormErrorsAndValidation(t *testing.T) {
	e := setup(t)
	e.login()

	// 1. SiteForm shows cert_id error clearly when auth_method=pubkey and no site cert exists
	res, body := e.do("POST", "/sites", url.Values{
		"name": {"site-x509"}, "subnets": {"192.168.90.0/24"}, "auth_method": {"pubkey"}, "enabled": {"on"},
	}, e.safe())
	if res.StatusCode != 200 || !strings.Contains(body, "Sertifikat site wajib dipilih") {
		t.Fatalf("site pubkey validation error not rendered: %d %s", res.StatusCode, body)
	}

	// 2. When a user X.509 cert exists, UserForm password input must NOT have HTML5 required attribute so pubkey/eap-tls users can submit
	e.api.certs = []map[string]any{
		{"id": 50.0, "name": "alice-x509", "san": "alice@corp.id", "target_type": "user", "serial": "AA11", "revoked": false},
	}
	_, uForm := e.do("GET", "/akun/baru", nil, hx)
	if strings.Contains(uForm, `name="password" autocomplete="new-password" placeholder="Wajib untuk EAP-MSCHAPv2 (kosongkan jika pakai X.509/EAP-TLS)" required`) {
		t.Fatalf("password input must not force HTML5 required when user certs exist: %s", uForm)
	}
	if !strings.Contains(uForm, "alice-x509") {
		t.Fatalf("user cert option missing from create form")
	}

	// 3. PolicyForm renders source_ref / destination_ref validation errors visibly
	res, pBody := e.do("POST", "/kebijakan", url.Values{
		"name": {"bad-ref"}, "source_type": {"site"}, "source_ref": {""}, "destination_type": {"site"}, "destination_ref": {""}, "protocol": {"all"},
	}, e.safe())
	if res.StatusCode != 200 || !strings.Contains(pBody, "Pilih entitas source") || !strings.Contains(pBody, "Pilih site tujuan") {
		t.Fatalf("policy ref validation errors not rendered: %d %s", res.StatusCode, pBody)
	}
}

func TestWizardGuidedInlinePKIForS2SAndC2S(t *testing.T) {
	e := setup(t)
	e.login()

	// 1. S2S Create Wizard renders 4 steps + inline PKI mode selector
	_, sForm := e.do("GET", "/sites/baru", nil, hx)
	for _, want := range []string{"data-wizard", "Identity &amp; Auth", "Network &amp; Peering", "Crypto &amp; Review", "Download", `name="cert_mode"`, "Create New Certificate Now", "Use Existing Certificate"} {
		if !strings.Contains(sForm, want) {
			t.Errorf("S2S wizard form missing %q", want)
		}
	}

	// 2. Submit S2S with inline PKI (cert_mode=new) -> sends create_cert & lands on Step 4 with cert downloads!
	res, sBody := e.do("POST", "/sites", url.Values{
		"name": {"site-pki"}, "subnets": {"192.168.88.0/24"},
		"auth_method": {"pubkey"}, "cert_mode": {"new"},
		"cert_name": {"site-pki-cert"}, "cert_no_expiration": {"0", "on"},
		"allow_vpc": {"0", "on"}, "nat": {"0", "on"}, "encap": {"0", "on"}, "enabled": {"on"},
	}, e.safe())
	if res.StatusCode != 200 {
		t.Fatalf("S2S inline PKI create: %d %s", res.StatusCode, sBody)
	}
	lastSite := e.api.bodies[len(e.api.bodies)-1]
	cc, ok := lastSite["create_cert"].(map[string]any)
	if !ok || cc["name"] != "site-pki-cert" || cc["no_expiration"] != true {
		t.Fatalf("expected create_cert in S2S payload, got %#v", lastSite)
	}
	for _, want := range []string{"Site Ready", "site-pki", "/unduh/pki/certs/", "/cert.crt", "/bundle.p12", "/unduh/sites/", "/swanctl", "/json"} {
		if !strings.Contains(sBody, want) {
			t.Errorf("S2S Step 4 inline PKI missing %q", want)
		}
	}

	// 3. C2S Create Wizard renders 4 steps + inline PKI mode + Access Mode (Select Access Target vs Access Target by C2S Group) even with 0 groups
	_, uForm := e.do("GET", "/akun/baru", nil, hx)
	for _, want := range []string{"data-wizard", "Account &amp; Auth", "Access &amp; Group", "Traffic &amp; Review", "Download", `name="cert_mode"`, "Create New Certificate Now", `name="access_mode"`, "Select Access Target", "Access Target by C2S Group", "C2S Groups"} {
		if !strings.Contains(uForm, want) {
			t.Errorf("C2S wizard form missing %q", want)
		}
	}

	// 4. Submit C2S with inline PKI (auth_method=pubkey, cert_mode=new) -> sends create_cert & lands on Step 4!
	res, uBody := e.do("POST", "/akun", url.Values{
		"username": {"alice-pki"}, "auth_method": {"pubkey"}, "cert_mode": {"new"},
		"cert_name": {"alice-pki-cert"}, "cert_validity_days": {"365"},
		"allow_vpc_present": {"1"}, "allow_vpc": {"0", "on"},
		"allow_all_sites_present": {"1"}, "allow_all_sites": {"0"},
		"allowed_sites_present": {"1"}, "enabled": {"on"},
	}, e.safe())
	if res.StatusCode != 200 {
		t.Fatalf("C2S inline PKI create: %d %s", res.StatusCode, uBody)
	}
	lastUser := e.api.bodies[len(e.api.bodies)-1]
	ucc, ok := lastUser["create_cert"].(map[string]any)
	if !ok || ucc["name"] != "alice-pki-cert" || ucc["validity_days"] != 365.0 {
		t.Fatalf("expected create_cert in C2S payload, got %#v", lastUser)
	}
	for _, want := range []string{"Account Ready", "alice-pki", "/manual.conf", "/profil.json", "/cert.crt", "/bundle.p12"} {
		if !strings.Contains(uBody, want) {
			t.Errorf("C2S Step 4 inline PKI missing %q", want)
		}
	}

	// 5. Validation error on Step 2 (S2S subnets) restores data-initial-step="2"; Step 3 (C2S max_sessions) restores "3"
	_, badS2S := e.do("POST", "/sites", url.Values{"name": {"site-bad"}, "subnets": {"not-a-cidr"}}, e.safe())
	if !strings.Contains(badS2S, `data-initial-step="2"`) {
		t.Errorf("S2S step 2 error did not restore step 2")
	}
	_, badC2SGrp := e.do("POST", "/akun", url.Values{"username": {"u-badgrp"}, "password": {"Secret-123"}, "access_mode": {"group"}}, e.safe())
	if !strings.Contains(badC2SGrp, `data-initial-step="2"`) || !strings.Contains(badC2SGrp, "Pilih minimal satu C2S Group") {
		t.Errorf("C2S step 2 empty group error did not restore step 2: %s", badC2SGrp)
	}
	_, badC2S := e.do("POST", "/akun", url.Values{"username": {"u-bad"}, "password": {"Secret-123"}, "max_sessions": {"9"}}, e.safe())
	if !strings.Contains(badC2S, `data-initial-step="3"`) {
		t.Errorf("C2S step 3 error did not restore step 3")
	}
}

func TestEnterpriseTelcoSiteFormAndDetail(t *testing.T) {
	e := setup(t)
	e.login()

	res, body := e.do("POST", "/sites", url.Values{
		"name": {"telco-tbs"}, "address": {"198.51.100.59"}, "ike_id": {"198.51.100.59"},
		"auth_method": {"psk"}, "psk": {"*#9AB2&Xy@zQ$k"},
		"subnets": {"10.88.1.10/32"}, "local_ts": {"10.10.7.15/32"},
		"allow_vpc": {"0"}, "nat": {"0"}, "encap": {"0"},
		"start_action": {"start"}, "dpd_delay": {"30"},
		"ike_lifetime": {"86400"}, "esp_lifetime": {"86400"},
		"enabled": {"on"},
	}, e.safe())
	if res.StatusCode != 200 || !strings.Contains(body, "Site Ready") {
		t.Fatalf("create telco site: %d %s", res.StatusCode, body)
	}
	last := e.api.bodies[len(e.api.bodies)-1]
	if last["psk"] != "*#9AB2&Xy@zQ$k" || last["local_ts"] != "10.10.7.15/32" || last["start_action"] != "start" || last["ike_lifetime"] != 86400.0 || last["esp_lifetime"] != 86400.0 {
		t.Fatalf("telco site payload mismatch: %#v", last)
	}
	// Edit form prefills enterprise fields
	_, edit := e.do("GET", "/sites/21/ubah", nil, hx)
	for _, want := range []string{"10.10.7.15/32", `value="start" selected`, `value="86400"`, `name="ike_lifetime"`, `name="esp_lifetime"`, `name="local_ts"`} {
		if !strings.Contains(edit, want) {
			t.Errorf("edit form missing %q", want)
		}
	}
	// Detail modal shows lifetimes, start_action, and auto encap
	_, det := e.do("GET", "/sites/21/configure", nil, hx)
	for _, want := range []string{"Lifetime 86400s", "Always-On (start)", "auto"} {
		if !strings.Contains(det, want) {
			t.Errorf("detail modal missing %q", want)
		}
	}
}

func TestQAAuditUISecurityHardening(t *testing.T) {
	e := setup(t)

	// 1. Login brute-force rate limiting returns 429 with Retry-After after 10 failures (UI-03)
	for i := 0; i < 10; i++ {
		res, _ := e.do("POST", "/login", url.Values{"username": {"admin"}, "password": {"wrong-pass"}}, map[string]string{"Origin": e.srv.URL})
		if res.StatusCode != 401 {
			t.Fatalf("attempt %d expected 401, got %d", i+1, res.StatusCode)
		}
	}
	res429, body429 := e.do("POST", "/login", url.Values{"username": {"admin"}, "password": {testAdminPass}}, map[string]string{"Origin": e.srv.URL})
	if res429.StatusCode != 429 || res429.Header.Get("Retry-After") == "" || !strings.Contains(body429, "Terlalu banyak") {
		t.Fatalf("expected 429 + Retry-After on 11th login, got %d ra=%q", res429.StatusCode, res429.Header.Get("Retry-After"))
	}

	// 2. Default JSON profile download omits password (D1=A), while Vault endpoint explicitly requests include_password=true
	e2 := setup(t)
	e2.login()
	resProf, profBody := e2.do("GET", "/unduh/akun/3/profil.json", nil, nil)
	if resProf.StatusCode != 200 || strings.Contains(profBody, "DO-NOT-EXPORT") {
		t.Fatalf("default profil.json must omit password: %d %s", resProf.StatusCode, profBody)
	}
	resVault, vaultBody := e2.do("GET", "/akun/3/vault", nil, nil)
	if resVault.StatusCode != 200 || !strings.Contains(vaultBody, "DO-NOT-EXPORT") {
		t.Fatalf("vault must return password via include_password=true: %d %s", resVault.StatusCode, vaultBody)
	}
}
