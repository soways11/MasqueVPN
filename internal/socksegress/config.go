// Package socksegress implements the server-to-server SOCKS5 transport.
package socksegress

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	ServerFile   = "server.json"
	ClientFile   = "client.json"
	UpstreamFile = "upstream.json"
	alpn         = "masquevpn-socks/1"
)

// Profile is the shareable configuration. It contains a password and a trust
// anchor for this SOCKS listener only.
type Profile struct {
	Version     int    `json:"version"`
	Address     string `json:"address"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	Certificate string `json:"certificate"`
}

type ServerConfig struct {
	Profile
	Listen     string `json:"listen"`
	PrivateKey string `json:"private_key"`
}

func parseAddress(address string, requireHost bool) (string, error) {
	host, port, err := net.SplitHostPort(address)
	n, numErr := strconv.ParseUint(port, 10, 16)
	if err != nil || numErr != nil || n == 0 || requireHost && host == "" {
		return "", errors.New("нужен адрес host:port с числовым портом от 1 до 65535")
	}
	if strings.ContainsAny(host, " \t\r\n/\\%@") {
		return "", errors.New("недопустимый адрес SOCKS5")
	}
	return host, nil
}

func (p Profile) tlsConfig() (*tls.Config, error) {
	if p.Version != 1 || len(p.Username) == 0 || len(p.Username) > 255 || len(p.Password) < 16 || len(p.Password) > 255 {
		return nil, errors.New("неподдерживаемая версия или недопустимые учётные данные SOCKS5")
	}
	host, err := parseAddress(p.Address, true)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode([]byte(p.Certificate))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, errors.New("в конфиге SOCKS5 нужен один сертификат PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("не удалось разобрать сертификат SOCKS5")
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: host, Roots: roots}); err != nil {
		return nil, fmt.Errorf("сертификат SOCKS5: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: host, NextProtos: []string{alpn}}, nil
}

func (s ServerConfig) serverTLS() (*tls.Config, error) {
	if _, err := s.Profile.tlsConfig(); err != nil {
		return nil, err
	}
	if _, err := parseAddress(s.Listen, false); err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair([]byte(s.Certificate), []byte(s.PrivateKey))
	if err != nil {
		return nil, fmt.Errorf("ключ TLS SOCKS5: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, NextProtos: []string{alpn}}, nil
}

func decode(r io.Reader, dst any) error {
	const maxConfig = 16 << 10
	data, err := io.ReadAll(io.LimitReader(r, maxConfig+1))
	if err != nil {
		return err
	}
	if len(data) > maxConfig {
		return errors.New("слишком большой конфиг SOCKS5")
	}
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil || d.Decode(new(json.RawMessage)) != io.EOF {
		return errors.New("некорректный JSON конфига SOCKS5")
	}
	return nil
}

func ReadProfile(r io.Reader) (Profile, error) {
	var p Profile
	if err := decode(r, &p); err != nil {
		return Profile{}, err
	}
	_, err := p.tlsConfig()
	return p, err
}

func LoadProfile(path string) (Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return Profile{}, err
	}
	defer f.Close()
	return ReadProfile(f)
}

func LoadServer(path string) (ServerConfig, error) {
	var s ServerConfig
	f, err := os.Open(path)
	if err != nil {
		return s, err
	}
	defer f.Close()
	if err := decode(f, &s); err != nil {
		return s, err
	}
	_, err = s.serverTLS()
	return s, err
}

func newServer(listen, address string) (ServerConfig, error) {
	host, err := parseAddress(address, true)
	if err != nil {
		return ServerConfig{}, err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return ServerConfig{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return ServerConfig{}, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: serial, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		cert.IPAddresses = []net.IP{ip}
	} else {
		cert.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		return ServerConfig{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return ServerConfig{}, err
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return ServerConfig{}, err
	}
	return ServerConfig{Listen: listen, PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), Profile: Profile{
		Version: 1, Address: address, Username: "masquevpn", Password: base64.RawURLEncoding.EncodeToString(secret[:]),
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	}}, nil
}

// Init preserves the identity and exported credentials on reinstall. The
// server config is the source of truth if export was interrupted.
func Init(dir, listen, address string) error {
	path := filepath.Join(dir, ServerFile)
	s, err := LoadServer(path)
	if errors.Is(err, os.ErrNotExist) {
		s, err = newServer(listen, address)
		if err != nil {
			return err
		}
		if _, err := s.serverTLS(); err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		if err := writeConfig(path, s, false); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return err
			}
			s, err = LoadServer(path)
		}
	}
	if err != nil {
		return err
	}
	if s.Listen != listen || s.Address != address {
		return errors.New("у существующего SOCKS5 другой адрес или порт")
	}
	return WriteProfile(filepath.Join(dir, ClientFile), s.Profile)
}

func WriteProfile(path string, p Profile) error {
	return writeConfig(path, p, true)
}

func writeConfig(path string, value any, replace bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".socks-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(value)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if replace {
		return os.Rename(f.Name(), path)
	}
	return os.Link(f.Name(), path)
}
