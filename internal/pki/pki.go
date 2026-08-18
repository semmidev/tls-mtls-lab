package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Paths describes all generated PKI artifacts used by the lab.
type Paths struct {
	RootDir string

	RootKey    string
	RootCRT    string
	RootSerial string

	IntermediateKey    string
	IntermediateCSR    string
	IntermediateCRT    string
	IntermediateSerial string

	ServerKey string
	ServerCSR string
	ServerCRT string

	ClientKey string
	ClientCSR string
	ClientCRT string

	OrderKey string
	OrderCSR string
	OrderCRT string

	PaymentKey string
	PaymentCSR string
	PaymentCRT string
}

func NewPaths(root string) Paths {
	pkiDir := filepath.Join(root, "pki")
	certDir := filepath.Join(root, "certs")
	return Paths{
		RootDir:            root,
		RootKey:            filepath.Join(pkiDir, "ca.key.pem"),
		RootCRT:            filepath.Join(pkiDir, "ca.crt.pem"),
		RootSerial:         filepath.Join(pkiDir, "ca.srl"),
		IntermediateKey:    filepath.Join(pkiDir, "intermediate.key.pem"),
		IntermediateCSR:    filepath.Join(pkiDir, "intermediate.csr.pem"),
		IntermediateCRT:    filepath.Join(pkiDir, "intermediate.crt.pem"),
		IntermediateSerial: filepath.Join(pkiDir, "intermediate.srl"),
		ServerKey:          filepath.Join(certDir, "server.key.pem"),
		ServerCSR:          filepath.Join(certDir, "server.csr.pem"),
		ServerCRT:          filepath.Join(certDir, "server.crt.pem"),
		ClientKey:          filepath.Join(certDir, "client.key.pem"),
		ClientCSR:          filepath.Join(certDir, "client.csr.pem"),
		ClientCRT:          filepath.Join(certDir, "client.crt.pem"),
		OrderKey:           filepath.Join(certDir, "order.key.pem"),
		OrderCSR:           filepath.Join(certDir, "order.csr.pem"),
		OrderCRT:           filepath.Join(certDir, "order.crt.pem"),
		PaymentKey:         filepath.Join(certDir, "payment.key.pem"),
		PaymentCSR:         filepath.Join(certDir, "payment.csr.pem"),
		PaymentCRT:         filepath.Join(certDir, "payment.crt.pem"),
	}
}

func EnsureDirs(root string) error {
	for _, dir := range []string{filepath.Join(root, "pki"), filepath.Join(root, "certs"), filepath.Join(root, "logs")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func GenerateLab(root string, logger *slog.Logger, force bool) (Paths, error) {
	if err := EnsureDirs(root); err != nil {
		return Paths{}, err
	}
	p := NewPaths(root)

	if !force && fileExists(p.RootCRT) && fileExists(p.IntermediateCRT) && fileExists(p.ServerCRT) && fileExists(p.OrderCRT) && fileExists(p.PaymentCRT) {
		logger.Info("PKI already exists", "root", root)
		return p, nil
	}

	logger.Info("generating root CA", "path", p.RootCRT)
	rootKey, err := generateKey()
	if err != nil {
		return p, err
	}
	rootTemplate, err := certificateTemplate("TLS Lab Root CA", true, true, 3650)
	if err != nil {
		return p, err
	}
	rootCertDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		return p, err
	}
	if err := writeKey(p.RootKey, rootKey); err != nil {
		return p, err
	}
	if err := writeCert(p.RootCRT, rootCertDER); err != nil {
		return p, err
	}
	if err := writeSerial(p.RootSerial, rootTemplate.SerialNumber); err != nil {
		return p, err
	}

	logger.Info("generating intermediate CA")
	intermediateKey, err := generateKey()
	if err != nil {
		return p, err
	}
	intermediateTemplate, err := certificateTemplate("TLS Lab Intermediate CA", true, false, 1825)
	if err != nil {
		return p, err
	}
	if err := writeKey(p.IntermediateKey, intermediateKey); err != nil {
		return p, err
	}
	intCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: intermediateTemplate.Subject, PublicKey: &intermediateKey.PublicKey}, intermediateKey)
	if err != nil {
		return p, err
	}
	if err := writeCSR(p.IntermediateCSR, intCSR); err != nil {
		return p, err
	}
	rootCert, err := loadCertificate(p.RootCRT)
	if err != nil {
		return p, err
	}
	signedIntDER, err := x509.CreateCertificate(rand.Reader, intermediateTemplate, rootCert, &intermediateKey.PublicKey, rootKey)
	if err != nil {
		return p, err
	}
	if err := writeCert(p.IntermediateCRT, signedIntDER); err != nil {
		return p, err
	}
	if err := writeSerial(p.IntermediateSerial, intermediateTemplate.SerialNumber); err != nil {
		return p, err
	}

	intermediateCert, err := loadCertificate(p.IntermediateCRT)
	if err != nil {
		return p, err
	}

	entities := []struct {
		name    string
		keyPath string
		csrPath string
		crtPath string
		dns     []string
		ips     []net.IP
		client  bool
		server  bool
	}{
		{"api.example.local", p.ServerKey, p.ServerCSR, p.ServerCRT, []string{"api.example.local", "localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, false, true},
		{"client.example.local", p.ClientKey, p.ClientCSR, p.ClientCRT, []string{"client.example.local"}, nil, true, false},
		{"order-service", p.OrderKey, p.OrderCSR, p.OrderCRT, []string{"order-service", "localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, true, true},
		{"payment-service", p.PaymentKey, p.PaymentCSR, p.PaymentCRT, []string{"payment-service", "localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, true, true},
	}

	for _, e := range entities {
		logger.Info("generating workload certificate", "identity", e.name)
		key, err := generateKey()
		if err != nil {
			return p, err
		}
		template, err := leafTemplate(e.name, e.dns, e.ips, e.client, e.server)
		if err != nil {
			return p, err
		}
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: template.Subject, DNSNames: template.DNSNames, IPAddresses: template.IPAddresses, PublicKey: &key.PublicKey}, key)
		if err != nil {
			return p, err
		}
		if err := writeKey(e.keyPath, key); err != nil {
			return p, err
		}
		if err := writeCSR(e.csrPath, csrDER); err != nil {
			return p, err
		}
		crtDER, err := x509.CreateCertificate(rand.Reader, template, intermediateCert, &key.PublicKey, intermediateKey)
		if err != nil {
			return p, err
		}
		if err := writeCert(e.crtPath, crtDER); err != nil {
			return p, err
		}
	}

	logger.Info("PKI generation complete")
	return p, nil
}

// ServerAuth returns the x509 extended key usage used for server certificates.
func ServerAuth() x509.ExtKeyUsage { return x509.ExtKeyUsageServerAuth }

// ClientAuth returns the x509 extended key usage used for client certificates.
func ClientAuth() x509.ExtKeyUsage { return x509.ExtKeyUsageClientAuth }

func VerifyChain(certPath, rootPath, intermediatePath string, hostname string, usage x509.ExtKeyUsage) error {
	cert, err := loadCertificate(certPath)
	if err != nil {
		return err
	}
	root, err := loadCertificate(rootPath)
	if err != nil {
		return err
	}
	intermediate, err := loadCertificate(intermediatePath)
	if err != nil {
		return err
	}

	roots := x509.NewCertPool()
	roots.AddCert(root)
	inters := x509.NewCertPool()
	inters.AddCert(intermediate)

	opts := x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: hostname, KeyUsages: []x509.ExtKeyUsage{usage}}
	_, err = cert.Verify(opts)
	return err
}

func Inspect(certPath string, logger *slog.Logger) error {
	cert, err := loadCertificate(certPath)
	if err != nil {
		return err
	}
	logger.Info("certificate details",
		"file", certPath,
		"subject", cert.Subject.String(),
		"issuer", cert.Issuer.String(),
		"serial", cert.SerialNumber.String(),
		"not_before", cert.NotBefore.Format(time.RFC3339),
		"not_after", cert.NotAfter.Format(time.RFC3339),
		"is_ca", cert.IsCA,
		"dns_names", strings.Join(cert.DNSNames, ","),
		"ips", ipStrings(cert.IPAddresses),
		"key_usage", fmt.Sprint(cert.KeyUsage),
		"ext_key_usages", fmt.Sprint(cert.ExtKeyUsage),
	)
	return nil
}

func fileExists(path string) bool { _, err := os.Stat(path); return err == nil }

func generateKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

func certificateTemplate(commonName string, ca, selfSigned bool, days int) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now().Add(-5 * time.Minute)
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: commonName, Organization: []string{"TLS Lab"}}, NotBefore: now, NotAfter: now.Add(time.Duration(days) * 24 * time.Hour), BasicConstraintsValid: true, IsCA: ca}
	if ca {
		t.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	}
	if selfSigned {
		t.SubjectKeyId = []byte{1, 2, 3, 4}
	}
	return t, nil
}

func leafTemplate(commonName string, dns []string, ips []net.IP, client, server bool) (*x509.Certificate, error) {
	t, err := certificateTemplate(commonName, false, false, 90)
	if err != nil {
		return nil, err
	}
	t.DNSNames = dns
	t.IPAddresses = ips
	t.KeyUsage = x509.KeyUsageDigitalSignature
	if client {
		t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	if server {
		t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	}
	return t, nil
}

func writeKey(path string, key *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	return writePEM(path, "EC PRIVATE KEY", der, 0o600)
}

func writeCSR(path string, der []byte) error {
	return writePEM(path, "CERTIFICATE REQUEST", der, 0o644)
}
func writeCert(path string, der []byte) error { return writePEM(path, "CERTIFICATE", der, 0o644) }

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

func writeSerial(path string, serial *big.Int) error {
	return os.WriteFile(path, []byte(serial.Text(16)+"\n"), 0o644)
}

func loadCertificate(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}
