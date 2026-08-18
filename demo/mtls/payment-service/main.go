package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"tls-mtls-lab/internal/logging"
	"tls-mtls-lab/internal/pki"
)

func main() {
	logger := logging.New(true)
	root, _ := os.Getwd()
	paths := pki.NewPaths(root)

	cert, err := tls.LoadX509KeyPair(paths.PaymentCRT, paths.PaymentKey)
	if err != nil {
		logger.Error("load payment keypair failed", "error", err)
		os.Exit(1)
	}
	intermediatePEM, err := os.ReadFile(paths.IntermediateCRT)
	if err != nil {
		logger.Error("read intermediate failed", "error", err)
		os.Exit(1)
	}
	block, _ := pem.Decode(intermediatePEM)
	if block == nil {
		logger.Error("invalid intermediate PEM")
		os.Exit(1)
	}
	cert.Certificate = append(cert.Certificate, block.Bytes)

	clientCAPool := x509.NewCertPool()
	if !clientCAPool.AppendCertsFromPEM(mustRead(paths.RootCRT)) {
		logger.Error("failed to load trusted root CA")
		os.Exit(1)
	}
	// ClientCAs is used both for trust validation and to advertise acceptable
	// issuer names in the TLS CertificateRequest. Include the intermediate
	// issuer so Go clients can select order-service's certificate.
	if !clientCAPool.AppendCertsFromPEM(mustRead(paths.IntermediateCRT)) {
		logger.Error("failed to load intermediate CA")
		os.Exit(1)
	}

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAPool,
		NextProtos:   []string{"http/1.1"},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs := r.TLS
		peer := "unknown"
		if len(cs.PeerCertificates) > 0 {
			peer = cs.PeerCertificates[0].Subject.CommonName
		}
		logger.Info("mTLS request authenticated",
			"method", r.Method,
			"path", r.URL.Path,
			"peer_common_name", peer,
			"peer_verified_chains", len(cs.VerifiedChains),
			"tls_version", tls.VersionName(cs.Version),
			"cipher", tls.CipherSuiteName(cs.CipherSuite),
		)
		_, _ = fmt.Fprintf(w, "hello from payment-service; authenticated peer=%s\n", peer)
	})

	srv := &http.Server{Addr: "127.0.0.1:9443", TLSConfig: tlsConfig, Handler: handler}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		logger.Info("shutting down payment-service")
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Info("starting mTLS payment-service", "addr", srv.Addr, "client_auth", "RequireAndVerifyClientCert")
	if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		logger.Error("payment-service stopped", "error", err)
		os.Exit(1)
	}
}

func mustRead(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return b
}
