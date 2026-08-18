package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"

	"tls-mtls-lab/internal/logging"
	"tls-mtls-lab/internal/pki"
)

func main() {
	logger := logging.New(true)
	root, _ := os.Getwd()
	paths := pki.NewPaths(root)

	roots := x509.NewCertPool()
	addPEMCert(logger, roots, paths.RootCRT, "root CA")
	logger.Info("HTTP client configured", "trusted_root", paths.RootCRT, "url", "https://127.0.0.1:8443")

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    roots,
			ServerName: "api.example.local", // SAN in server.crt; avoids hostname mismatch.
			NextProtos: []string{"http/1.1"},
		},
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1:8443/hello", nil)
	if err != nil {
		logger.Error("create request failed", "error", err)
		os.Exit(1)
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		logger.Error("HTTPS request failed", "elapsed", time.Since(start), "error", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	cs := resp.TLS
	logger.Info("TLS handshake verified",
		"elapsed", time.Since(start),
		"status", resp.Status,
		"protocol", tls.VersionName(cs.Version),
		"cipher", tls.CipherSuiteName(cs.CipherSuite),
		"server_name", cs.ServerName,
		"peer_cert_count", len(cs.PeerCertificates),
		"verified_chains", len(cs.VerifiedChains),
	)
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		logger.Info("server identity",
			"subject", leaf.Subject.String(),
			"issuer", leaf.Issuer.String(),
			"dns_names", leaf.DNSNames,
		)
	}
	logger.Info("HTTP response", "body", string(body))
	fmt.Print(string(body))
}

func addPEMCert(logger *slog.Logger, pool *x509.CertPool, path, label string) {
	b, err := os.ReadFile(path)
	if err != nil {
		logger.Error("read CA failed", "label", label, "path", path, "error", err)
		os.Exit(1)
	}
	block, _ := pem.Decode(b)
	if block == nil || !pool.AppendCertsFromPEM(b) {
		logger.Error("append CA failed", "label", label, "path", path)
		os.Exit(1)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		logger.Error("parse CA failed", "label", label, "path", path, "error", err)
		os.Exit(1)
	}
	logger.Debug("trusted CA loaded", "label", label, "subject", cert.Subject.String())
}
