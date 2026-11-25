package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	certName    = "tls.crt"
	keyName     = "tls.key"
	maxPEMFile  = 64 << 10
	certYears   = 10
	certSubject = "map-goblin-docker-exporter"
)

// Certificate errors name the file, never its content.
var (
	errKeyFile    = errors.New("TLS key refused: it must be a regular file readable by its owner only (0600 or 0400), holding one PEM private key")
	errCertFile   = errors.New("TLS certificate refused: it must be a regular PEM file that matches its key")
	errCertNoKey  = errors.New("the data folder holds tls.crt without tls.key: remove tls.crt to make a new certificate (Atlas must then pin the new fingerprint)")
	errDataFolder = errors.New("ATLAS_EXPORTER_DATA_DIR is not a folder the exporter can use")
	errCertCreate = errors.New("could not write the generated certificate to ATLAS_EXPORTER_DATA_DIR")
	errKeyType    = errors.New("tls.key in the data folder is not an ECDSA P-256 key")
)

// loadOrCreateCert returns the server certificate and its SHA-256
// fingerprint (colon-separated hex, public). With certFile and keyFile set
// it loads those. Otherwise it uses tls.crt and tls.key in dataDir: on first
// start it makes a self-signed ECDSA P-256 certificate, writing the key as a
// new 0600 file (O_EXCL, never overwriting), and reuses both afterwards. A
// key left without its certificate gets a new certificate; a certificate
// without its key is refused.
func loadOrCreateCert(dataDir, certFile, keyFile string, now time.Time) (tls.Certificate, string, bool, error) {
	if certFile != "" || keyFile != "" {
		c, err := loadPair(certFile, keyFile, true)
		if err != nil {
			return tls.Certificate{}, "", false, err
		}
		return c, fingerprint(c.Certificate[0]), false, nil
	}
	st, err := os.Lstat(dataDir)
	if err != nil || !st.IsDir() {
		return tls.Certificate{}, "", false, errDataFolder
	}
	certPath, keyPath := filepath.Join(dataDir, certName), filepath.Join(dataDir, keyName)
	_, certErr := os.Lstat(certPath)
	_, keyErr := os.Lstat(keyPath)
	certGone, keyGone := errors.Is(certErr, fs.ErrNotExist), errors.Is(keyErr, fs.ErrNotExist)
	switch {
	case certErr != nil && !certGone, keyErr != nil && !keyGone:
		return tls.Certificate{}, "", false, errDataFolder
	case !certGone && !keyGone:
		c, err := loadPair(certPath, keyPath, false)
		if err != nil {
			return tls.Certificate{}, "", false, err
		}
		return c, fingerprint(c.Certificate[0]), false, nil
	case !certGone:
		return tls.Certificate{}, "", false, errCertNoKey
	}
	var key *ecdsa.PrivateKey
	if keyGone {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, "", false, errCertCreate
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return tls.Certificate{}, "", false, errCertCreate
		}
		block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		clear(der)
		err = writeNew(keyPath, block, 0o600)
		clear(block)
		if err != nil {
			return tls.Certificate{}, "", false, err
		}
	} else {
		b, err := readPEMFile(keyPath, true, false)
		if err != nil {
			return tls.Certificate{}, "", false, err
		}
		k, err := parseKey(b)
		clear(b)
		if err != nil {
			return tls.Certificate{}, "", false, err
		}
		ek, ok := k.(*ecdsa.PrivateKey)
		if !ok || ek.Curve != elliptic.P256() {
			return tls.Certificate{}, "", false, errKeyType
		}
		key = ek
	}
	der, err := selfSigned(key, now)
	if err != nil {
		return tls.Certificate{}, "", false, errCertCreate
	}
	if err := writeNew(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, "", false, err
	}
	c := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return c, fingerprint(der), true, nil
}

// selfSigned makes a server certificate for key. Atlas pins its SHA-256, so
// the names in it only matter to the local healthcheck.
func selfSigned(key *ecdsa.PrivateKey, now time.Time) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: certSubject},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(certYears, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
}

// loadPair loads a certificate and its key. follow allows symlinks, for
// files the operator names (Kubernetes mounts secrets as links); files in
// the data folder are never followed.
func loadPair(certPath, keyPath string, follow bool) (tls.Certificate, error) {
	certPEM, err := readPEMFile(certPath, false, follow)
	if err != nil {
		return tls.Certificate{}, errCertFile
	}
	keyPEM, err := readPEMFile(keyPath, true, follow)
	if err != nil {
		return tls.Certificate{}, err
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	clear(keyPEM)
	if err != nil || len(c.Certificate) == 0 {
		return tls.Certificate{}, errCertFile
	}
	return c, nil
}

func parseKey(b []byte) (crypto.Signer, error) {
	block, rest := pem.Decode(b)
	if block == nil || strings.TrimSpace(string(rest)) != "" {
		return nil, errKeyFile
	}
	defer clear(block.Bytes)
	switch block.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errKeyFile
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, errKeyFile
		}
		return s, nil
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, errKeyFile
		}
		return k, nil
	}
	return nil, errKeyFile
}

// readPEMFile reads a small regular file, without following a symlink
// unless follow is set; the file itself is checked either way. A secret
// file must be readable by its owner only.
func readPEMFile(p string, secret, follow bool) ([]byte, error) {
	bad := errCertFile
	if secret {
		bad = errKeyFile
	}
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if !follow {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(p, flags, 0) // #nosec G304 -- operator-named file or a fixed name in the data folder
	if err != nil {
		return nil, bad
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxPEMFile || (secret && st.Mode().Perm()&0o077 != 0) {
		return nil, bad
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPEMFile+1))
	if err != nil || len(b) > maxPEMFile || len(b) == 0 {
		clear(b)
		return nil, bad
	}
	return b, nil
}

// writeNew writes b to a new file at p (O_EXCL: it never replaces one) and
// syncs it. A failed write removes the partial file.
func writeNew(p string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode) // #nosec G304 -- fixed name in the data folder
	if err != nil {
		return errCertCreate
	}
	_, werr := f.Write(b)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		_ = os.Remove(p)
		return errCertCreate
	}
	return nil
}

// fingerprint is the SHA-256 of a DER certificate as colon-separated
// uppercase hex, the form openssl prints. Atlas accepts it as given.
func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(sum))
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}
