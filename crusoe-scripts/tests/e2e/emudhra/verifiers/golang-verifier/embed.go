// embed.go loads the verifier's test material. The PEM files are committed
// under testdata/ next to this file (see testdata/README.md for where each
// cert came from); they are read from disk rather than go:embed so the
// harness can also point the verifier at a directory when running inside a
// scratch container.
package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

var (
	dataDirOnce sync.Once
	dataDir     string
)

// testdataDir resolves the directory holding the test material: the
// testdata/ directory next to the executable, overridable with
// EMUDHRA_VERIFIER_DATA for containerized runs.
func testdataDir() string {
	dataDirOnce.Do(func() {
		if d := os.Getenv("EMUDHRA_VERIFIER_DATA"); d != "" {
			dataDir = d
			return
		}
		exe, err := os.Executable()
		if err != nil {
			dataDir = "testdata"
			return
		}
		dataDir = filepath.Join(filepath.Dir(exe), "testdata")
		if _, err := os.Stat(dataDir); err != nil {
			dataDir = "testdata"
		}
	})
	return dataDir
}

func mustRead(name string) []byte {
	data, err := os.ReadFile(filepath.Join(testdataDir(), name))
	if err != nil {
		panic(fmt.Sprintf("verifier testdata: %v", err))
	}
	return data
}

// mustCert parses the first certificate in a testdata PEM file.
func mustCert(name string) *x509.Certificate {
	data := mustRead(name)
	block, _ := pem.Decode(data)
	if block == nil {
		panic(fmt.Sprintf("verifier testdata: %s: no PEM block", name))
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		panic(fmt.Sprintf("verifier testdata: %s: %v", name, err))
	}
	return cert
}

// parseAll parses every certificate in a PEM bundle.
func parseAll(data []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			certs = append(certs, cert)
		}
	}
	return certs
}
