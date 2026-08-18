.PHONY: pki verify https-server https-client mtls-server mtls-client demo clean test

pki:
	go run ./cmd/tlslab init-pki -v

verify:
	go run ./cmd/tlslab verify -v

inspect-server:
	go run ./cmd/tlslab inspect -file certs/server.crt.pem -v

https-server:
	go run ./demo/https/server

https-client:
	go run ./demo/https/client

mtls-server:
	go run ./demo/mtls/payment-service

mtls-client:
	go run ./demo/mtls/order-service

test:
	go test ./...

demo: pki
	@echo "Terminal 1: make https-server"
	@echo "Terminal 2: make https-client"
	@echo "Then for mTLS:"
	@echo "Terminal 3: make mtls-server"
	@echo "Terminal 4: make mtls-client"

clean:
	rm -f pki/*.pem pki/*.srl certs/*.pem logs/*.log
