package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"tls-mtls-lab/internal/logging"
	"tls-mtls-lab/internal/pki"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	root, _ := os.Getwd()
	logger := logging.New(false)
	switch os.Args[1] {
	case "init-pki":
		fs := flag.NewFlagSet("init-pki", flag.ExitOnError)
		dir := fs.String("dir", root, "lab project root")
		force := fs.Bool("force", false, "regenerate PKI")
		verbose := fs.Bool("v", false, "debug logging")
		_ = fs.Parse(os.Args[2:])
		logger = logging.New(*verbose)
		paths, err := pki.GenerateLab(filepath.Clean(*dir), logger, *force)
		exitOnErr(logger, err)
		logger.Info("artifacts", "root_ca", paths.RootCRT, "intermediate_ca", paths.IntermediateCRT, "server", paths.ServerCRT, "client", paths.ClientCRT, "order", paths.OrderCRT, "payment", paths.PaymentCRT)
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		dir := fs.String("dir", root, "lab project root")
		verbose := fs.Bool("v", false, "debug logging")
		_ = fs.Parse(os.Args[2:])
		logger = logging.New(*verbose)
		paths := pki.NewPaths(filepath.Clean(*dir))
		logger.Info("verifying server certificate chain")
		exitOnErr(logger, pki.VerifyChain(paths.ServerCRT, paths.RootCRT, paths.IntermediateCRT, "api.example.local", pki.ServerAuth()))
		logger.Info("server chain valid")
		logger.Info("verifying order-service certificate for client authentication")
		exitOnErr(logger, pki.VerifyChain(paths.OrderCRT, paths.RootCRT, paths.IntermediateCRT, "", pki.ClientAuth()))
		logger.Info("order-service client certificate valid")
	case "inspect":
		fs := flag.NewFlagSet("inspect", flag.ExitOnError)
		file := fs.String("file", "", "certificate PEM path")
		verbose := fs.Bool("v", false, "debug logging")
		_ = fs.Parse(os.Args[2:])
		logger = logging.New(*verbose)
		if *file == "" {
			exitOnErr(logger, fmt.Errorf("-file is required"))
		}
		exitOnErr(logger, pki.Inspect(*file, logger))
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Print(`tlslab - TLS/mTLS learning lab

Commands:
  init-pki   Generate root CA, intermediate CA, CSRs, leaf certificates and keys
  verify     Verify leaf certificate chains against the lab Root CA
  inspect    Inspect a certificate

Examples:
  go run ./cmd/tlslab init-pki
  go run ./cmd/tlslab inspect -file certs/server.crt.pem
`)
}

func exitOnErr(logger *slog.Logger, err error) {
	if err != nil {
		logger.Error("command failed", "error", err)
		os.Exit(1)
	}
}
