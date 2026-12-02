# verifier testdata

Real certificates, no network needed at verify time.

| File | What it is | Where it came from |
|---|---|---|
| `good-letsencrypt.crt` + `.inter.crt` | Live chain for `letsencrypt.org` (leaf → Let's Encrypt intermediate → ISRG root) | `openssl s_client -showcerts` against letsencrypt.org, 2026-10-29 |
| `good-digicert.crt` + `.inter.crt` | Live chain for `www.digicert.com` (→ DigiCert Global Root G2) | `openssl s_client` against www.digicert.com, 2026-10-29 |
| `good-amazon.crt` + `.inter.crt` | Live chain for `www.amazontrust.com` (→ Amazon Root CA 1) | `openssl s_client` against www.amazontrust.com, 2026-10-29 |
| `distrusted-aaa.crt` | Real leaf `CN=we-are-lost.com` issued by `EM EV TLS CA - G3B` (eMudhra BV) — publicly logged in CT | crt.sh min_cert_id 30010056908 |
| `distrusted-aaa.inter.crt` | The issuing intermediate `EM EV TLS CA - G3B`, the cross-sign variant issued by **AAA Certificate Services** (a distrusted root) | crt.sh id 18518841942 |
| `pre-fix-bundle.crt` | The 142-cert CA bundle shipped inside the CMK add-on images **before the fix** (contains AAA Certificate Services + emSign ECC Root CA - G3) | extracted from `registry.k8s.io/coredns/coredns:v1.12.3` via `docker cp` |
| `post-fix-bundle.crt` | The 118-cert alpine 3.22 bundle the fix installs (digest `sha256:2e0b81d…`, none of the four distrusted roots) | `docker run alpine:3.22@sha256:2e0b81d… cat /etc/ssl/certs/ca-certificates.crt` |

The verifier pins `CurrentTime` inside each leaf's own validity window, so
the one-day PoC leaf (`we-are-lost.com`) stays usable as a chain-semantics
test regardless of wall clock.

**Negative control:** `-expect pre-fix` flips the distrusted assertions —
the eMudhra chain must *verify* against `pre-fix-bundle.crt`. That proves
the test material really exercises the trust path, not just filename
matching.
