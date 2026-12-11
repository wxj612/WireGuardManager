package main

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"
)

//go:embed web
var webFS embed.FS

type App struct {
	st *Store
	wg *WG

	smu      sync.Mutex
	sessions map[string]time.Time
	fails    map[string][]time.Time
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func main() {
	st, err := OpenStore(env("WGM_DATA", "./data"))
	if err != nil {
		log.Fatal(err)
	}
	a := &App{
		st:       st,
		wg:       &WG{ConfDir: env("WGM_CONF_DIR", "/etc/wireguard"), DryRun: env("WGM_DRY_RUN", "") == "1"},
		sessions: map[string]time.Time{},
		fails:    map[string][]time.Time{},
	}
	if err := a.bootstrap(); err != nil {
		log.Fatal(err)
	}
	sub, _ := fs.Sub(webFS, "web")
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("POST /api/login", a.login)
	mux.HandleFunc("POST /api/logout", a.auth(a.logout))
	mux.HandleFunc("GET /api/me", a.auth(func(w http.ResponseWriter, r *http.Request) {
		jsonOut(w, map[string]string{"username": a.st.D.Admin.Username})
	}))
	mux.HandleFunc("POST /api/password", a.auth(a.changePassword))
	mux.HandleFunc("GET /api/server", a.auth(a.getServer))
	mux.HandleFunc("PUT /api/server", a.auth(a.putServer))
	mux.HandleFunc("POST /api/server/{action}", a.auth(a.serverAction))
	mux.HandleFunc("GET /api/status", a.auth(a.status))
	mux.HandleFunc("GET /api/peers", a.auth(a.listPeers))
	mux.HandleFunc("POST /api/peers", a.auth(a.createPeer))
	mux.HandleFunc("PUT /api/peers/{id}", a.auth(a.updatePeer))
	mux.HandleFunc("DELETE /api/peers/{id}", a.auth(a.deletePeer))
	mux.HandleFunc("POST /api/peers/{id}/toggle", a.auth(a.togglePeer))
	mux.HandleFunc("GET /api/peers/{id}/config", a.auth(a.peerConfig))
	mux.HandleFunc("GET /api/peers/{id}/qr.png", a.auth(a.peerQR))

	addr := env("WGM_LISTEN", ":8080")
	log.Printf("WireGuardManager listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

// bootstrap creates the initial admin and server config on first run.
func (a *App) bootstrap() error {
	d := &a.st.D
	changed := false
	if d.Admin.Username == "" {
		user, pass := env("WGM_ADMIN_USER", "admin"), os.Getenv("WGM_ADMIN_PASS")
		if pass == "" {
			pass = randHex(6)
			log.Printf("=== Initial admin credentials: %s / %s (change after login) ===", user, pass)
		}
		h, _ := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
		d.Admin = Admin{user, string(h)}
		changed = true
	}
	if d.Server.PrivateKey == "" {
		priv, pub, err := GenKeyPair()
		if err != nil {
			return err
		}
		ep := env("WGM_ENDPOINT", "")
		if ep == "" {
			ep = "your.server.ip:51820"
		}
		d.Server = Server{
			Interface: "wg0", PrivateKey: priv, PublicKey: pub,
			Address: "10.8.0.1/24", ListenPort: 51820, Endpoint: ep, DNS: "1.1.1.1",
			PostUp:   "iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE",
			PostDown: "iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE",
		}
		changed = true
	}
	if changed {
		if err := a.st.save(); err != nil {
			return err
		}
	}
	if err := a.wg.Write(d); err != nil {
		log.Printf("warning: write config: %v", err)
	}
	if env("WGM_AUTOSTART", "1") == "1" && !a.wg.IsUp(d.Server.Interface) {
		if err := a.wg.Up(d.Server.Interface); err != nil {
			log.Printf("warning: autostart: %v", err)
		}
	}
	return nil
}

// ---------- helpers ----------

func jsonOut(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(v)
}

// ---------- auth ----------

func (a *App) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("wgm_session")
		a.smu.Lock()
		exp, ok := time.Time{}, false
		if err == nil {
			exp, ok = a.sessions[c.Value]
		}
		if ok && time.Now().After(exp) {
			delete(a.sessions, c.Value)
			ok = false
		}
		a.smu.Unlock()
		if !ok {
			fail(w, 401, "unauthorized")
			return
		}
		// CSRF defence for state-changing calls (SameSite cookie + header check)
		if r.Method != "GET" && r.Header.Get("X-Requested-With") != "wgm" {
			fail(w, 403, "bad request")
			return
		}
		h(w, r)
	}
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	a.smu.Lock()
	recent := a.fails[ip][:0]
	for _, t := range a.fails[ip] {
		if time.Since(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	a.fails[ip] = recent
	blocked := len(recent) >= 5
	a.smu.Unlock()
	if blocked {
		fail(w, 429, "too many failed attempts, try again later")
		return
	}
	var in struct{ Username, Password string }
	if decode(r, &in) != nil {
		fail(w, 400, "bad request")
		return
	}
	ad := a.st.D.Admin
	if in.Username != ad.Username || bcrypt.CompareHashAndPassword([]byte(ad.PassHash), []byte(in.Password)) != nil {
		a.smu.Lock()
		a.fails[ip] = append(a.fails[ip], time.Now())
		a.smu.Unlock()
		fail(w, 401, "invalid username or password")
		return
	}
	tok := randHex(32)
	a.smu.Lock()
	a.sessions[tok] = time.Now().Add(24 * time.Hour)
	a.smu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "wgm_session", Value: tok, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: 86400})
	jsonOut(w, map[string]string{"username": ad.Username})
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("wgm_session"); err == nil {
		a.smu.Lock()
		delete(a.sessions, c.Value)
		a.smu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "wgm_session", Path: "/", MaxAge: -1})
	jsonOut(w, map[string]bool{"ok": true})
}

func (a *App) changePassword(w http.ResponseWriter, r *http.Request) {
	var in struct{ Old, New string }
	if decode(r, &in) != nil || len(in.New) < 8 {
		fail(w, 400, "new password must be at least 8 characters")
		return
	}
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	if bcrypt.CompareHashAndPassword([]byte(a.st.D.Admin.PassHash), []byte(in.Old)) != nil {
		fail(w, 403, "old password incorrect")
		return
	}
	h, _ := bcrypt.GenerateFromPassword([]byte(in.New), bcrypt.DefaultCost)
	a.st.D.Admin.PassHash = string(h)
	if err := a.st.save(); err != nil {
		fail(w, 500, err.Error())
		return
	}
	jsonOut(w, map[string]bool{"ok": true})
}

// ---------- server ----------

var ifaceRe = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,15}$`)

func (a *App) getServer(w http.ResponseWriter, r *http.Request) {
	a.st.mu.Lock()
	s := a.st.D.Server
	a.st.mu.Unlock()
	s.PrivateKey = ""
	jsonOut(w, map[string]any{"server": s, "up": a.wg.IsUp(s.Interface)})
}

func (a *App) putServer(w http.ResponseWriter, r *http.Request) {
	var in Server
	if decode(r, &in) != nil {
		fail(w, 400, "bad request")
		return
	}
	if !ifaceRe.MatchString(in.Interface) {
		fail(w, 400, "invalid interface name")
		return
	}
	if _, _, err := net.ParseCIDR(in.Address); err != nil {
		fail(w, 400, "address must be CIDR, e.g. 10.8.0.1/24")
		return
	}
	if in.ListenPort < 1 || in.ListenPort > 65535 {
		fail(w, 400, "invalid listen port")
		return
	}
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	cur := a.st.D.Server
	if in.Interface != cur.Interface && a.wg.IsUp(cur.Interface) {
		fail(w, 409, "stop the interface before renaming it")
		return
	}
	in.PrivateKey, in.PublicKey = cur.PrivateKey, cur.PublicKey
	a.st.D.Server = in
	if err := a.st.save(); err != nil {
		fail(w, 500, err.Error())
		return
	}
	msg := ""
	if err := a.wg.Write(&a.st.D); err != nil {
		msg = err.Error()
	}
	jsonOut(w, map[string]any{"ok": true, "warning": msg, "note": "restart the interface to apply address/port/PostUp changes"})
}

func (a *App) serverAction(w http.ResponseWriter, r *http.Request) {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	iface := a.st.D.Server.Interface
	var err error
	switch r.PathValue("action") {
	case "up":
		if err = a.wg.Write(&a.st.D); err == nil {
			err = a.wg.Up(iface)
		}
	case "down":
		err = a.wg.Down(iface)
	case "restart":
		a.wg.Down(iface)
		if err = a.wg.Write(&a.st.D); err == nil {
			err = a.wg.Up(iface)
		}
	default:
		fail(w, 404, "unknown action")
		return
	}
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	jsonOut(w, map[string]bool{"ok": true})
}

func (a *App) status(w http.ResponseWriter, r *http.Request) {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	stats := a.wg.Stats(a.st.D.Server.Interface)
	var rx, tx int64
	online, enabled := 0, 0
	for _, p := range a.st.D.Peers {
		if p.Enabled {
			enabled++
		}
		if s, ok := stats[p.PublicKey]; ok {
			rx += s.RX
			tx += s.TX
			if s.LatestHandshake > 0 && time.Since(time.Unix(s.LatestHandshake, 0)) < 3*time.Minute {
				online++
			}
		}
	}
	jsonOut(w, map[string]any{
		"up": a.wg.IsUp(a.st.D.Server.Interface), "interface": a.st.D.Server.Interface,
		"peers": len(a.st.D.Peers), "enabled": enabled, "online": online, "rx": rx, "tx": tx,
		"publicKey": a.st.D.Server.PublicKey,
	})
}

// ---------- peers ----------

type peerView struct {
	*Peer
	PrivateKey   string `json:"-"`
	PresharedKey string `json:"-"`
	PeerStat
	Online bool `json:"online"`
}

func (a *App) listPeers(w http.ResponseWriter, r *http.Request) {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	stats := a.wg.Stats(a.st.D.Server.Interface)
	out := []peerView{}
	for _, p := range a.st.D.Peers {
		s := stats[p.PublicKey]
		out = append(out, peerView{Peer: p, PeerStat: s,
			Online: s.LatestHandshake > 0 && time.Since(time.Unix(s.LatestHandshake, 0)) < 3*time.Minute})
	}
	jsonOut(w, out)
}

type peerIn struct {
	Name       string `json:"name"`
	AllowedIPs string `json:"allowedIPs"`
	Address    string `json:"address"`
	Keepalive  int    `json:"keepalive"`
}

func validCIDRList(s string) bool {
	for _, c := range strings.Split(s, ",") {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(c)); err != nil {
			return false
		}
	}
	return s != ""
}

func (a *App) createPeer(w http.ResponseWriter, r *http.Request) {
	var in peerIn
	if decode(r, &in) != nil || strings.TrimSpace(in.Name) == "" {
		fail(w, 400, "name is required")
		return
	}
	if in.AllowedIPs == "" {
		in.AllowedIPs = "0.0.0.0/0, ::/0"
	}
	if !validCIDRList(in.AllowedIPs) {
		fail(w, 400, "invalid allowedIPs")
		return
	}
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	if in.Address == "" {
		addr, err := a.st.nextAddress()
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		in.Address = addr
	} else if !a.addrFree(in.Address, "") {
		fail(w, 409, "address invalid or already in use")
		return
	}
	priv, pub, err := GenKeyPair()
	psk, err2 := GenPSK()
	if err != nil || err2 != nil {
		fail(w, 500, "key generation failed")
		return
	}
	p := &Peer{ID: randHex(8), Name: strings.TrimSpace(in.Name), PrivateKey: priv, PublicKey: pub, PresharedKey: psk,
		Address: in.Address, AllowedIPs: in.AllowedIPs, Keepalive: in.Keepalive, Enabled: true, CreatedAt: time.Now()}
	a.st.D.Peers = append(a.st.D.Peers, p)
	a.commit(w, p)
}

func (a *App) addrFree(addr, selfID string) bool {
	ip, _, err := net.ParseCIDR(addr)
	if err != nil {
		return false
	}
	if sip, _, e := net.ParseCIDR(a.st.D.Server.Address); e == nil && sip.Equal(ip) {
		return false
	}
	for _, p := range a.st.D.Peers {
		if p.ID == selfID {
			continue
		}
		if pip, _, e := net.ParseCIDR(p.Address); e == nil && pip.Equal(ip) {
			return false
		}
	}
	return true
}

func (a *App) find(id string) *Peer {
	for _, p := range a.st.D.Peers {
		if p.ID == id {
			return p
		}
	}
	return nil
}

// commit saves and applies; must hold st.mu.
func (a *App) commit(w http.ResponseWriter, v any) {
	if err := a.st.save(); err != nil {
		fail(w, 500, err.Error())
		return
	}
	if err := a.wg.Write(&a.st.D); err != nil {
		fail(w, 500, "saved, but apply failed: "+err.Error())
		return
	}
	jsonOut(w, v)
}

func (a *App) updatePeer(w http.ResponseWriter, r *http.Request) {
	var in peerIn
	if decode(r, &in) != nil || strings.TrimSpace(in.Name) == "" || !validCIDRList(in.AllowedIPs) {
		fail(w, 400, "invalid input")
		return
	}
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	p := a.find(r.PathValue("id"))
	if p == nil {
		fail(w, 404, "not found")
		return
	}
	if in.Address != "" && in.Address != p.Address {
		if !a.addrFree(in.Address, p.ID) {
			fail(w, 409, "address invalid or already in use")
			return
		}
		p.Address = in.Address
	}
	p.Name, p.AllowedIPs, p.Keepalive = strings.TrimSpace(in.Name), in.AllowedIPs, in.Keepalive
	a.commit(w, p)
}

func (a *App) deletePeer(w http.ResponseWriter, r *http.Request) {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	id := r.PathValue("id")
	for i, p := range a.st.D.Peers {
		if p.ID == id {
			a.st.D.Peers = append(a.st.D.Peers[:i], a.st.D.Peers[i+1:]...)
			a.commit(w, map[string]bool{"ok": true})
			return
		}
	}
	fail(w, 404, "not found")
}

func (a *App) togglePeer(w http.ResponseWriter, r *http.Request) {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	p := a.find(r.PathValue("id"))
	if p == nil {
		fail(w, 404, "not found")
		return
	}
	p.Enabled = !p.Enabled
	a.commit(w, p)
}

func (a *App) peerConfig(w http.ResponseWriter, r *http.Request) {
	a.st.mu.Lock()
	p := a.find(r.PathValue("id"))
	var cfg string
	if p != nil {
		cfg = ClientConfig(&a.st.D, p)
	}
	a.st.mu.Unlock()
	if p == nil {
		fail(w, 404, "not found")
		return
	}
	name := regexp.MustCompile(`[^a-zA-Z0-9_-]`).ReplaceAllString(p.Name, "_")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.conf"`, name))
	w.Write([]byte(cfg))
}

func (a *App) peerQR(w http.ResponseWriter, r *http.Request) {
	a.st.mu.Lock()
	p := a.find(r.PathValue("id"))
	var cfg string
	if p != nil {
		cfg = ClientConfig(&a.st.D, p)
	}
	a.st.mu.Unlock()
	if p == nil {
		fail(w, 404, "not found")
		return
	}
	png, err := qrcode.Encode(cfg, qrcode.Medium, 320)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(png)))
	w.Write(png)
}
