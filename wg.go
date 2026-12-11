package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// GenKeyPair returns a WireGuard (private, public) base64 key pair.
func GenKeyPair() (string, string, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	return base64.StdEncoding.EncodeToString(priv[:]), pubFromPriv(priv[:]), nil
}

func pubFromPriv(priv []byte) string {
	pub, _ := curve25519.X25519(priv, curve25519.Basepoint)
	return base64.StdEncoding.EncodeToString(pub)
}

func PublicKeyOf(privB64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("invalid private key")
	}
	return pubFromPriv(b), nil
}

func GenPSK() (string, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

// ServerConfig renders the wg-quick config of the server interface.
func ServerConfig(d *Data) string {
	s := d.Server
	var b strings.Builder
	b.WriteString("# Managed by WireGuardManager - do not edit manually\n[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\nListenPort = %d\nPrivateKey = %s\n", s.Address, s.ListenPort, s.PrivateKey)
	if s.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", s.MTU)
	}
	for _, l := range strings.Split(s.PostUp, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			fmt.Fprintf(&b, "PostUp = %s\n", l)
		}
	}
	for _, l := range strings.Split(s.PostDown, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			fmt.Fprintf(&b, "PostDown = %s\n", l)
		}
	}
	for _, p := range d.Peers {
		if !p.Enabled {
			continue
		}
		fmt.Fprintf(&b, "\n# %s\n[Peer]\nPublicKey = %s\n", oneLine(p.Name), p.PublicKey)
		if p.PresharedKey != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey)
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", p.Address)
	}
	return b.String()
}

// ClientConfig renders a peer's client-side config.
func ClientConfig(d *Data, p *Peer) string {
	s := d.Server
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s\n", p.PrivateKey, p.Address)
	if s.DNS != "" {
		fmt.Fprintf(&b, "DNS = %s\n", s.DNS)
	}
	if s.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", s.MTU)
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\n", s.PublicKey)
	if p.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey)
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\nEndpoint = %s\n", p.AllowedIPs, s.Endpoint)
	if p.Keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.Keepalive)
	}
	return b.String()
}

func oneLine(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
}

type WG struct {
	ConfDir string
	DryRun  bool
}

func (w *WG) confPath(iface string) string { return filepath.Join(w.ConfDir, iface+".conf") }

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (w *WG) IsUp(iface string) bool {
	if w.DryRun {
		_, err := os.Stat(w.confPath(iface) + ".up")
		return err == nil
	}
	_, err := run("wg", "show", iface)
	return err == nil
}

// Write writes the config file and, if the interface is up, hot-reloads it.
func (w *WG) Write(d *Data) error {
	if err := os.MkdirAll(w.ConfDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(w.confPath(d.Server.Interface), []byte(ServerConfig(d)), 0o600); err != nil {
		return err
	}
	if w.DryRun || !w.IsUp(d.Server.Interface) {
		return nil
	}
	// syncconf: apply peer changes without dropping connections.
	strip, err := run("wg-quick", "strip", d.Server.Interface)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "wgsync*.conf")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	tmp.WriteString(strip)
	tmp.Close()
	_, err = run("wg", "syncconf", d.Server.Interface, tmp.Name())
	return err
}

func (w *WG) Up(iface string) error {
	if w.DryRun {
		return os.WriteFile(w.confPath(iface)+".up", nil, 0o600)
	}
	_, err := run("wg-quick", "up", iface)
	return err
}

func (w *WG) Down(iface string) error {
	if w.DryRun {
		os.Remove(w.confPath(iface) + ".up")
		return nil
	}
	_, err := run("wg-quick", "down", iface)
	return err
}

type PeerStat struct {
	Endpoint        string `json:"endpoint"`
	LatestHandshake int64  `json:"latestHandshake"`
	RX              int64  `json:"rx"`
	TX              int64  `json:"tx"`
}

// Stats parses `wg show <iface> dump`, keyed by peer public key.
func (w *WG) Stats(iface string) map[string]PeerStat {
	res := map[string]PeerStat{}
	if w.DryRun {
		return res
	}
	out, err := run("wg", "show", iface, "dump")
	if err != nil {
		return res
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i, l := range lines {
		if i == 0 {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) < 8 {
			continue
		}
		hs, _ := strconv.ParseInt(f[4], 10, 64)
		rx, _ := strconv.ParseInt(f[5], 10, 64)
		tx, _ := strconv.ParseInt(f[6], 10, 64)
		ep := f[2]
		if ep == "(none)" {
			ep = ""
		}
		res[f[0]] = PeerStat{Endpoint: ep, LatestHandshake: hs, RX: rx, TX: tx}
	}
	return res
}
