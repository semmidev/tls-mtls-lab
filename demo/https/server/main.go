package main

import (
	"context"
	"crypto/tls"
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

	logger.Info("starting HTTPS server", "addr", "127.0.0.1:8443")
	cert, err := tls.LoadX509KeyPair(paths.ServerCRT, paths.ServerKey)
	if err != nil {
		logger.Error("load server keypair failed", "error", err)
		os.Exit(1)
	}

	// The certificate file only contains the leaf. Include the intermediate
	// in the server's Certificate message, matching real TLS deployments.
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

	tlsConfig := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		NextProtos:       []string{"http/1.1"},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs := r.TLS
		logger.Info("HTTP request received",
			"method", r.Method,
			"path", r.URL.Path,
			"remote", r.RemoteAddr,
			"tls_version", tlsVersion(cs.Version),
			"cipher", tls.CipherSuiteName(cs.CipherSuite),
			"server_name", cs.ServerName,
			"negotiated_protocol", cs.NegotiatedProtocol,
		)
		_, _ = fmt.Fprintf(w, "hello from HTTPS server\n")
	})

	srv := &http.Server{Addr: "127.0.0.1:8443", TLSConfig: tlsConfig, Handler: handler}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		logger.Info("shutting down HTTPS server")
		_ = srv.Shutdown(shutdownCtx)
	}()

	// TLSConfig already contains the certificate, so ListenAndServeTLS reads
	// no additional cert/key files. Empty arguments are intentional.
	if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		logger.Error("HTTPS server stopped", "error", err)
		os.Exit(1)
	}
}

func tlsVersion(v uint16) string {
	return tls.VersionName(v)
}
