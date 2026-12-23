package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestServeRejectsIncompleteTLSConfiguration(t *testing.T) {
	for _, args := range [][]string{
		{"--tls-cert", "missing"},
		{"--tls-key", "missing"},
		{"--tls-cert", "missing", "--tls-key", "missing"},
	} {
		if err := serve(args); err == nil {
			t.Fatalf("accepted invalid TLS configuration: %v", args)
		}

	}
}

func TestServeRejectsNonLoopbackLiveWithoutTLS(t *testing.T) {
	err := serve([]string{"--listen", "0.0.0.0:7317", "--allow-nonloopback", "--mode", "live"})
	if err == nil || err.Error() != "non-loopback live access requires TLS" {
		t.Fatalf("non-loopback live HTTP was not refused: %v", err)
	}
}

func TestServerTLSReloadsCertificateFiles(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	pair := server.TLS.Certificates[0]
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	keyPath := filepath.Join(t.TempDir(), "key.pem")
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := serverTLS(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.GetCertificate(&tls.ClientHelloInfo{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(certPath); err != nil {
		t.Fatal(err)
	}
	if _, err := config.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("server continued using a stale certificate after files changed")
	}
}
