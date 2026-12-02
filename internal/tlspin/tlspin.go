// Package tlspin generates the panel's self-signed certificate and computes
// public-key pins ("sha256//<base64 SHA-256 of the SPKI>", the curl
// --pinnedpubkey format) that agents use to trust such a panel.
package tlspin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

// Pin is the public-key pin of a certificate.
func Pin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
}

// Generate writes a self-signed ECDSA certificate for hosts (IP addresses or
// names) valid for years to certFile / keyFile (key 0600) and returns its pin.
func Generate(certFile, keyFile string, hosts []string, years int) (string, error) {
	if len(hosts) == 0 {
		return "", errors.New("at least one host name or IP address")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: hosts[0], Organization: []string{"Mahiru panel"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(years, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", err
	}
	leaf, _ := x509.ParseCertificate(der)
	return Pin(leaf), nil
}

// SelfSignedPin returns the pin of the leaf certificate in certFile when it
// is self-signed (clients cannot verify it through a CA), "" otherwise.
func SelfSignedPin(certFile string) (string, error) {
	raw, err := os.ReadFile(certFile)
	if err != nil {
		return "", err
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return "", errors.New("no PEM certificate in " + certFile)
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return "", err
	}
	// signed by its own key (CheckSignatureFrom would also demand a CA flag)
	if leaf.Issuer.String() != leaf.Subject.String() || leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return "", nil
	}
	return Pin(leaf), nil
}

var cache struct {
	sync.Mutex
	file string
	mod  time.Time
	pin  string
}

// CachedSelfSignedPin is SelfSignedPin, re-read only when the file changes.
func CachedSelfSignedPin(certFile string) string {
	st, err := os.Stat(certFile)
	if err != nil {
		return ""
	}
	cache.Lock()
	defer cache.Unlock()
	if cache.file == certFile && cache.mod.Equal(st.ModTime()) {
		return cache.pin
	}
	pin, _ := SelfSignedPin(certFile)
	cache.file, cache.mod, cache.pin = certFile, st.ModTime(), pin
	return pin
}
