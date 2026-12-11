package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Admin struct {
	Username string `json:"username"`
	PassHash string `json:"passHash"`
}

type Server struct {
	Interface  string `json:"interface"`
	PrivateKey string `json:"privateKey"`
	PublicKey  string `json:"publicKey"`
	Address    string `json:"address"`    // e.g. 10.8.0.1/24
	ListenPort int    `json:"listenPort"` // e.g. 51820
	Endpoint   string `json:"endpoint"`   // public host:port for clients
	DNS        string `json:"dns"`
	MTU        int    `json:"mtu"`
	PostUp     string `json:"postUp"`
	PostDown   string `json:"postDown"`
}

type Peer struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	PrivateKey   string    `json:"privateKey"`
	PublicKey    string    `json:"publicKey"`
	PresharedKey string    `json:"presharedKey"`
	Address      string    `json:"address"`    // e.g. 10.8.0.2/32
	AllowedIPs   string    `json:"allowedIPs"` // client-side routed networks
	Keepalive    int       `json:"keepalive"`
	Enabled      bool      `json:"enabled"`
	CreatedAt    time.Time `json:"createdAt"`
}

type Data struct {
	Admin  Admin   `json:"admin"`
	Server Server  `json:"server"`
	Peers  []*Peer `json:"peers"`
}

type Store struct {
	mu   sync.Mutex
	path string
	D    Data
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "data.json")}
	b, err := os.ReadFile(s.path)
	if err == nil {
		err = json.Unmarshal(b, &s.D)
	} else if os.IsNotExist(err) {
		err = nil
	}
	return s, err
}

// save must be called with mu held.
func (s *Store) save() error {
	b, err := json.MarshalIndent(s.D, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// nextAddress picks the first free host IP in the server subnet. Must hold mu.
func (s *Store) nextAddress() (string, error) {
	ip, ipnet, err := net.ParseCIDR(s.D.Server.Address)
	if err != nil {
		return "", err
	}
	used := map[string]bool{ip.String(): true}
	for _, p := range s.D.Peers {
		if pip, _, err := net.ParseCIDR(p.Address); err == nil {
			used[pip.String()] = true
		}
	}
	cur := ip.Mask(ipnet.Mask).To4()
	if cur == nil {
		return "", errors.New("only IPv4 subnets supported for auto-allocation")
	}
	for i := 0; i < 1<<20; i++ {
		for j := 3; j >= 0; j-- {
			cur[j]++
			if cur[j] != 0 {
				break
			}
		}
		if !ipnet.Contains(cur) {
			break
		}
		if !used[cur.String()] && cur[3] != 255 {
			return cur.String() + "/32", nil
		}
	}
	return "", errors.New("no free address in subnet")
}
