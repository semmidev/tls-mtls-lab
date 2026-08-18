package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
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

	clientCert, err := tls.LoadX509KeyPair(paths.OrderCRT, paths.OrderKey)
	if err != nil {
		logger.Error("load order keypair failed", "error", err)
		os.Exit(1)
	}
	intermediatePEM := mustRead(paths.IntermediateCRT)
	if block, _ := pem.Decode(intermediatePEM); block == nil {
		logger.Error("invalid intermediate PEM")
		os.Exit(1)
	} else {
		clientCert.Certificate = append(clientCert.Certificate, block.Bytes)
	}

	serverRoots := x509.NewCertPool()
	if !serverRoots.AppendCertsFromPEM(mustRead(paths.RootCRT)) {
		logger.Error("failed to load trusted root CA")
		os.Exit(1)
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{clientCert},
			RootCAs:      serverRoots,
			ServerName:   "payment-service",
			NextProtos:   []string{"http/1.1"},
		},
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}

	logger.Info("order-service starting", "target", "https://127.0.0.1:9443/pay", "client_identity", "order-service")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1:9443/pay", nil)
	if err != nil {
		logger.Error("create request failed", "error", err)
		os.Exit(1)
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		logger.Error("mTLS request failed", "elapsed", time.Since(start), "error", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	cs := resp.TLS

	logger.Info("mTLS handshake complete",
		"elapsed", time.Since(start),
		"status", resp.Status,
		"tls_version", tls.VersionName(cs.Version),
		"cipher", tls.CipherSuiteName(cs.CipherSuite),
		"peer_certificate_count", len(cs.PeerCertificates),
		"verified_chains", len(cs.VerifiedChains),
	)
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		logger.Info("authenticated server identity", "common_name", leaf.Subject.CommonName, "dns_names", leaf.DNSNames, "issuer", leaf.Issuer.CommonName)
	}
	logger.Info("payment response", "body", string(body))
	fmt.Print(string(body))
}

func mustRead(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	// Parse once so this demo makes it explicit that we're dealing with PEM CA material.
	if block, _ := pem.Decode(b); block == nil {
		panic("invalid PEM: " + path)
	}
	return b
}
