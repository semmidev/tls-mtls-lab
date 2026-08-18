# Go TLS / mTLS Lab

A self-contained learning lab for the TLS/mTLS concepts discussed in the conversation:

- Root CA (`ca.key.pem`, `ca.crt.pem`)
- Intermediate CA (`intermediate.key.pem`, `.csr.pem`, `.crt.pem`)
- Leaf private keys and CSRs
- Server certificate + client certificate
- Certificate chain verification
- HTTPS with TLS 1.3
- mTLS with client certificate verification
- Service identity: `order-service` ↔ `payment-service`
- Detailed `log/slog` handshake/request logs
- Certificate inspection
- Real Go `crypto/tls` + `crypto/x509`; no third-party crypto dependencies

## Layout

```text
.
├── cmd/tlslab/                    # CLI: generate / verify / inspect
├── internal/pki/                  # PKI generation + chain verification
├── internal/logging/              # slog setup
├── demo/
│   ├── https/
│   │   ├── server/                # HTTPS TLS 1.3 server
│   │   └── client/                # HTTPS client with explicit Root CA trust
│   └── mtls/
│       ├── order-service/         # mTLS client identity
│       └── payment-service/       # mTLS server requiring client cert
├── pki/                           # generated CA/intermediate artifacts
├── certs/                         # generated leaf artifacts
└── scripts/
```

## Requirements

Go 1.26+ is recommended.

## 1. Generate all PKI artifacts

```bash
go run ./cmd/tlslab init-pki -v
```

Generated tree:

```text
pki/
├── ca.key.pem                 # Root CA private key (secret)
├── ca.crt.pem                 # Root CA certificate
├── ca.srl                    # serial state
├── intermediate.key.pem      # Intermediate CA private key
├── intermediate.csr.pem     # CSR sent to Root CA
├── intermediate.crt.pem     # Root-signed Intermediate CA certificate
└── intermediate.srl         # serial state

certs/
├── server.key.pem
├── server.csr.pem
├── server.crt.pem
├── client.key.pem
├── client.csr.pem
├── client.crt.pem
├── order.key.pem
├── order.csr.pem
├── order.crt.pem
├── payment.key.pem
├── payment.csr.pem
└── payment.crt.pem
```

The generated hierarchy is:

```text
Root CA
  ca.key.pem + ca.crt.pem
        |
        | signs
        v
Intermediate CA
  intermediate.key.pem + intermediate.crt.pem
        |
        +---------------------------+
        |                           |
        v                           v
   api.example.local          order/payment service identities
        |                           |
        v                           v
   server.crt                  order.crt / payment.crt
```

## 2. Verify the PKI chains

```bash
go run ./cmd/tlslab verify -v
```

This verifies:

- `server.crt` → intermediate → root, with `ServerAuth` and SAN `api.example.local`
- `order.crt` → intermediate → root, with `ClientAuth`

## 3. Inspect a certificate

```bash
go run ./cmd/tlslab inspect -file certs/server.crt.pem -v
go run ./cmd/tlslab inspect -file certs/order.crt.pem -v
```

You will see subject, issuer, serial, validity, SAN, CA flag, key usage and extended key usage.

## 4. Real HTTPS handshake

Terminal 1:

```bash
go run ./demo/https/server
```

Terminal 2:

```bash
go run ./demo/https/client
```

The client deliberately trusts **only the generated Root CA**. The server sends its leaf plus intermediate certificate. Go then performs normal X.509 chain verification and hostname verification.

Expected flow:

```text
client
  |
  | ClientHello (TLS 1.3)
  v
server
  |
  | ServerHello
  | Certificate: server.crt + intermediate.crt
  | CertificateVerify (proves possession of server.key)
  | Finished
  v
client verifies:
  - SAN = api.example.local
  - validity window
  - signature chain
  - root CA trust
  - server proof-of-private-key
  |
  +---- encrypted HTTP ---->
```

The demo connects to `127.0.0.1:8443` but sets `ServerName=api.example.local`, because the certificate SAN contains `api.example.local` and TLS hostname verification must match an identity in the certificate.

## 5. Real mTLS between two services

Terminal 1:

```bash
go run ./demo/mtls/payment-service
```

Terminal 2:

```bash
go run ./demo/mtls/order-service
```

`payment-service` configures:

```go
tls.Config{
    MinVersion:   tls.VersionTLS13,
    Certificates: []tls.Certificate{paymentCert},
    ClientAuth:   tls.RequireAndVerifyClientCert,
    ClientCAs:    trustedRootPool,
}
```

`order-service` presents `order.crt + order.key` and verifies `payment-service` against the Root CA.

Flow:

```text
order-service                             payment-service
   |                                           |
   | ClientHello                              |
   |------------------------------------------>|
   |                                           |
   | ServerHello + payment certificate        |
   |<------------------------------------------|
   |                                           |
   | order certificate                        |
   |------------------------------------------>|
   |                                           |
   | both sides verify CA chain                |
   | both sides prove private-key possession  |
   |                                           |
   |<========= encrypted HTTP/mTLS ==========>|
```

The payment service extracts the authenticated peer certificate from `r.TLS.PeerCertificates` and logs the identity it saw.

## 6. Failure experiments

### Break server hostname verification

In `demo/https/client/main.go`, change:

```go
ServerName: "api.example.local",
```

to:

```go
ServerName: "wrong.example.local",
```

The handshake should fail with a hostname verification error.

### Break mTLS client authentication

Temporarily point `order-service` at a nonexistent/bad client keypair or remove:

```go
Certificates: []tls.Certificate{clientCert},
```

The payment server requires a verified client certificate, so the handshake should fail.

### Break CA trust

In the HTTPS client, replace the generated Root CA with another certificate. The server certificate chain should no longer be trusted.

## 7. How this maps to Kubernetes / service mesh

A Kubernetes Pod often has an application plus a proxy sidecar:

```text
order Pod                         payment Pod
+--------------------+            +--------------------+
| order app          |            | payment app        |
|       |            |            |        ^            |
|       v            |            |        |            |
| Envoy / proxy      |============| Envoy / proxy      |
| order.crt/key      |   mTLS     | payment.crt/key    |
+--------------------+            +--------------------+
```

The app may speak local HTTP to the sidecar, while the sidecars handle:

- certificate provisioning
- private key use
- TLS handshake
- client/server identity
- certificate rotation
- trust policy

This is the conceptual bridge to Istio, Linkerd, Consul Connect, Vault PKI, SPIFFE/SPIRE and Kubernetes workloads.

## 8. Security notes

This lab is intentionally local and educational. The generated `ca.key.pem` is extremely sensitive in a real environment. Do not commit generated private keys to Git. Production PKI normally uses a protected Root CA, an Intermediate CA, automated issuance/rotation, short-lived workload certificates, and a proper secret-management system.

## Commands cheat sheet

```bash
make pki
make verify
make inspect-server
make https-server
make https-client
make mtls-server
make mtls-client
make test
make clean
```
