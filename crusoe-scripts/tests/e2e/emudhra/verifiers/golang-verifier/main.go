// Package main implements the trust-store verifier for the CMK add-on
// eMudhra CA fix. It verifies a CA bundle the same way the add-ons
// themselves do — all four add-ons (CoreDNS, konnectivity-agent,
// kube-state-metrics, cert-manager) are written in Go and validate TLS
// chains with crypto/x509 over /etc/ssl/certs/ca-certificates.crt, the
// exact file the fix replaces with a clean bundle.
//
// What it proves about the bundle it is pointed at:
//
//   - Real public chains still verify: live leaves of Let's Encrypt
//     (ISRG Root X1), DigiCert (Global Root G2), and Amazon (Amazon Root
//     CA 1) verify through their real intermediates.
//   - The roots distrusted in CVE-2026-111943 are gone: a real,
//     publicly issued eMudhra chain (leaf → EM EV TLS CA - G3B → AAA
//     Certificate Services) no longer verifies.
//
// Leaves and intermediates are embedded from testdata/, so the verifier
// needs no network. Bundle paths are passed as arguments.
package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// distrustedRootCNs are the four eMudhra roots from CVE-2026-111943 that
// the fix must remove from every add-on's trust store.
var distrustedRootCNs = []string{
	"emSign ECC Root CA - G3",
	"AAA Certificate Services",
	"emSign Root TLS CA - G3",
	"emSign Root CS CA - G3",
}

// goodChain is one public chain that must keep verifying after the fix.
type goodChain struct {
	leafFile  string // testdata file with the leaf
	interFile string // testdata file with the intermediate(s)
	name      string // DNS name the leaf is verified for
	wantRoot  string // expected root CN fragment
}

var goodChains = []goodChain{
	{"good-letsencrypt.crt", "good-letsencrypt.inter.crt", "letsencrypt.org", "ISRG Root X"},
	{"good-digicert.crt", "good-digicert.inter.crt", "www.digicert.com", "DigiCert Global Root"},
	{"good-amazon.crt", "good-amazon.inter.crt", "www.amazontrust.com", "Amazon Root CA 1"},
}

// distrustedChains are the real eMudhra-issued chains that must NOT verify
// against a fixed bundle. The G3B intermediate is cross-signed by AAA
// Certificate Services (one of the four distrusted roots), so the chain
// exercises a real path into a distrusted root, not a filename check.
var distrustedChains = []struct {
	leafFile  string
	interFile string
	name      string
}{
	{"distrusted-aaa.crt", "distrusted-aaa.inter.crt", "we-are-lost.com via AAA Certificate Services"},
}

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: verifier [-expect {clean|pre-fix}] BUNDLE...\n"+
			"  verifier runs its chain checks against each BUNDLE (a ca-certificates.crt).\n"+
			"  -expect clean    (default) bundle must be the fixed one: good chains verify,\n"+
			"                   distrusted roots absent, distrusted chains fail.\n"+
			"  -expect pre-fix  bundle is a known-unfixed one (negative control): good\n"+
			"                   chains verify, distrusted roots present, distrusted chains verify.\n")
		flag.PrintDefaults()
	}
	expect := flag.String("expect", "clean", "clean | pre-fix")
	flag.Parse()
	if flag.NArg() < 1 || (*expect != "clean" && *expect != "pre-fix") {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(flag.Args(), *expect); err != nil {
		fmt.Fprintf(os.Stderr, "verifier: FAIL: %v\n", err)
		os.Exit(1)
	}
}

func run(bundles []string, expect string) error {
	fails := 0
	for _, path := range bundles {
		if err := verifyBundle(path, expect); err != nil {
			fmt.Fprintf(os.Stderr, "verifier: FAIL: %v\n", err)
			fails++
		}
	}
	if fails > 0 {
		return fmt.Errorf("%d of %d bundles failed", fails, len(bundles))
	}
	fmt.Printf("verifier: PASS: %d bundle(s) satisfy the %s expectations\n", len(bundles), expect)
	return nil
}

func verifyBundle(path string, expect string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	fmt.Printf("== %s\n", path)

	// 1. bundle sanity — the same gate the fix's init container enforces
	bundleCerts := parseAll(data)
	n := len(bundleCerts)
	fmt.Printf("   bundle: %d certificates\n", n)
	if n < 100 {
		return fmt.Errorf("%s: only %d certificates, the fix installs the full alpine bundle (118)", path, n)
	}

	// 2. none of the four distrusted roots may be present in a clean bundle
	present := []string{}
	for _, c := range bundleCerts {
		for _, cn := range distrustedRootCNs {
			if c.Subject.CommonName == cn {
				present = append(present, cn)
			}
		}
	}
	if expect == "clean" && len(present) > 0 {
		return fmt.Errorf("%s: distrusted roots still present: %s", path, strings.Join(present, ", "))
	}
	if expect == "pre-fix" && len(present) == 0 {
		return fmt.Errorf("%s: expected a pre-fix bundle containing distrusted roots, none found (bad negative control?)", path)
	}
	if len(present) > 0 {
		fmt.Printf("   distrusted roots present: %s\n", strings.Join(present, ", "))
	} else {
		fmt.Printf("   distrusted roots absent: all four gone\n")
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(data)

	// 3. good public chains still verify
	for _, gc := range goodChains {
		leaf, inters, at := loadChain(gc.leafFile, gc.interFile)
		chains, err := leaf.Verify(x509.VerifyOptions{
			Roots:         pool,
			DNSName:       gc.name,
			Intermediates: inters,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			CurrentTime:   at,
		})
		if err != nil {
			return fmt.Errorf("%s: good chain %s should verify but failed: %v", path, gc.name, err)
		}
		root := chains[0][len(chains[0])-1]
		if !strings.Contains(root.Subject.CommonName, gc.wantRoot) {
			return fmt.Errorf("%s: %s verified to unexpected root %q (want %q)", path, gc.name, root.Subject.CommonName, gc.wantRoot)
		}
		fmt.Printf("   ok: %s verifies to %q\n", gc.name, root.Subject.CommonName)
	}

	// 4. the distrusted eMudhra chains must fail (clean) / verify (pre-fix)
	for _, dc := range distrustedChains {
		leaf, inters, at := loadChain(dc.leafFile, dc.interFile)
		_, err := leaf.Verify(x509.VerifyOptions{
			Roots:         pool,
			Intermediates: inters,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			CurrentTime:   at,
		})
		if expect == "clean" {
			if err == nil {
				return fmt.Errorf("%s: distrusted chain %s still verifies — a distrusted root is trusted", path, dc.name)
			}
			fmt.Printf("   ok: %s no longer verifies: %s\n", dc.name, firstLine(err.Error()))
		} else {
			if err != nil {
				return fmt.Errorf("%s: pre-fix control: %s should still verify but failed: %v", path, dc.name, err)
			}
			// WARN, not ok: this line means the bundle under test still
			// TRUSTS a distrusted root — expected only for the pre-fix
			// negative control, and it must read as the vulnerability it is.
			fmt.Printf("   WARN (pre-fix control): %s still verifies through a distrusted root — this bundle is NOT fixed\n", dc.name)
		}
	}
	return nil
}

// loadChain reads a leaf and its intermediates from embedded testdata and
// pins CurrentTime inside the leaf's own validity window, so chain
// semantics are tested independently of the wall clock (the distrusted
// PoC leaf was issued for a single day; the good leaves are live certs).
func loadChain(leafFile, interFile string) (*x509.Certificate, *x509.CertPool, time.Time) {
	leaf := mustCert(leafFile)
	at := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)

	inters := x509.NewCertPool()
	for _, c := range parseAll(mustRead(interFile)) {
		inters.AddCert(c)
	}
	return leaf, inters, at
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
