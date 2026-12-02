// verify_trust.rs — Rust-tier trust-store verifier for the CMK add-on
// eMudhra CA fix.
//
// Rust add-ons in the fleet (vector) link BOTH TLS stacks:
//   - native-tls 0.2 → OpenSSL → default verify paths → /etc/ssl/certs
//     (ca-certificates.crt) — the file the fix's volume mount replaces
//   - rustls → rustls-native-certs (reads the OS store) or rustls's
//     webpki-roots (a BAKED-IN root set inside the binary — the mount
//     cannot fix that; only an image rebuild can, or the extended
//     patch's env override where the library supports it)
//
// This verifier exercises both stacks the way the add-on does:
//   1. native-tls: a real TLS connect with default trust — must verify a
//      good public chain and must see the mounted bundle.
//   2. rustls with native roots: same store, same assertions.
//   3. Baked-in roots detection is out of scope for a runtime verifier;
//      it is an image-content property, covered by scan-image.sh.
//
// Usage: cargo run --release -- --good https://letsencrypt.org --offline
// (offline mode: check bundle contents only, no network)
use std::env;
use std::fs;
use std::process::{Command, Stdio};

const DISTRUSTED: [&str; 4] = [
    "emSign ECC Root CA - G3",
    "AAA Certificate Services",
    "emSign Root TLS CA - G3",
    "emSign Root CS CA - G3",
];

fn bundle_subjects(path: &str) -> Vec<String> {
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("  FAIL: cannot read {}: {}", path, e);
            return vec![];
        }
    };
    let text = String::from_utf8_lossy(&data);
    let mut subjects = vec![];
    let mut blocks: Vec<String> = vec![];
    // Parse strictly between BEGIN and END markers (found by review,
    // 2026-11-24: splitting on END and keeping every non-dash line
    // mixed comment headers — "# Issuer:" etc. in certifi and RHEL
    // bundles — into the base64 body, and wrote it back as one long
    // unwrapped line; openssl then failed on the block and the cert
    // was silently dropped, so a dirty bundle could pass).
    let mut rest = text.as_ref();
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after_begin = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
        let end = match after_begin.find("-----END CERTIFICATE-----") {
            Some(e) => e,
            None => break,
        };
        let body_raw = &after_begin[..end];
        // keep only base64 characters; drop comment lines and whitespace
        let body: String = body_raw
            .lines()
            .filter(|l| !l.starts_with('#') && !l.starts_with("---"))
            .collect::<String>()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        rest = &after_begin[end + "-----END CERTIFICATE-----".len()..];
        if body.is_empty() {
            continue;
        }
        // wrap at 64 chars per RFC 7468 so openssl's PEM reader accepts it
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in body.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        blocks.push(pem);
    }
    // ONE openssl pipeline for the whole bundle (found by review,
    // 2026-11-24: one fork per PEM block meant ~118-140 processes per
    // run, under qemu emulation inside docker --platform linux/amd64 on
    // arm64 laptops — the same cost the Python verifier was changed to
    // avoid). The subject count is compared against the block count so
    // a silently dropped cert still fails.
    //
    // A MISSING openssl CLI is a TOOLING failure, not a verdict
    // (found by review, 2026-11-25: this verifier runs inside the
    // add-on images, which are distroless — no openssl, sometimes no
    // glibc for the dynamically-linked binary at all — so every bundle
    // "failed to parse" and the harness reported a confident DIRTY
    // diagnosis for a bundle that was never read. Exit code 2 tells
    // the harness the check could not run.)
    let p7 = Command::new("openssl")
        .args(["crl2pkcs7", "-nocrl", "-certfile", path])
        .output();
    if let Err(e) = &p7 {
        eprintln!(
            "  TOOLING: openssl CLI not available in this image ({}); \
             the bundle was not parsed",
            e
        );
        std::process::exit(2);
    }
    if let Ok(o) = &p7 {
        if o.status.success() {
            let out = Command::new("openssl")
                .args(["pkcs7", "-print_certs", "-noout"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn();
            if let Ok(mut child) = out {
                use std::io::Write;
                let _ = child.stdin.take().unwrap().write_all(&o.stdout);
                if let Ok(o2) = child.wait_with_output() {
                    subjects = String::from_utf8_lossy(&o2.stdout)
                        .lines()
                        .filter(|l| l.trim().starts_with("subject="))
                        .map(|l| l.trim().to_string())
                        .collect();
                }
            }
        }
    }
    if subjects.len() != blocks.len() {
        // fall back to the per-block form, then apply the SAME count
        // rule: a dropped cert must fail, not pass (found by review,
        // 2026-11-24: the per-block form silently skipped failed
        // blocks, so a distrusted root that failed to parse vanished)
        subjects = vec![];
        for pem in &blocks {
            let tmp = std::env::temp_dir().join("verify_trust_cert.pem");
            let _ = fs::write(&tmp, pem);
            let out = Command::new("openssl")
                .args(["x509", "-noout", "-subject", "-in"])
                .arg(&tmp)
                .output();
            if let Ok(o) = out {
                if o.status.success() {
                    subjects.push(String::from_utf8_lossy(&o.stdout).trim().to_string());
                }
            }
        }
        if subjects.len() != blocks.len() {
            eprintln!(
                "  FAIL: parsed {} subjects from {} certificates in {}",
                subjects.len(),
                blocks.len(),
                path
            );
            return vec![];
        }
    }
    subjects
}

fn check_bundle_clean(path: &str, expect_clean: bool) -> bool {
    let subjects = bundle_subjects(path);
    if subjects.is_empty() {
        eprintln!("  FAIL: no certificates parsed from {}", path);
        return false;
    }
    let bad: Vec<&str> = DISTRUSTED
        .iter()
        .filter(|d| subjects.iter().any(|s| s.contains(*d)))
        .cloned()
        .collect();
    if expect_clean && !bad.is_empty() {
        eprintln!("  FAIL: {} still contains distrusted roots: {:?}", path, bad);
        return false;
    }
    if !expect_clean && bad.is_empty() {
        eprintln!("  FAIL: {} expected distrusted roots (pre-fix control)", path);
        return false;
    }
    println!(
        "  ok: {}: {} certs, {}",
        path,
        subjects.len(),
        if bad.is_empty() { "no distrusted roots" } else { "distrusted roots present (pre-fix)" }
    );
    true
}

fn live_native_tls(host: &str, port: u16) -> bool {
    use native_tls::TlsConnector;
    use std::net::TcpStream;
    let connector = match TlsConnector::new() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("  FAIL: native-tls connector: {}", e);
            return false;
        }
    };
    let stream = match TcpStream::connect((host, port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("  FAIL: TCP to {}:{}: {}", host, port, e);
            return false;
        }
    };
    match connector.connect(host, stream) {
        Ok(_s) => {
            println!("  ok: native-tls (OpenSSL default paths) verifies {}:{}", host, port);
            true
        }
        Err(e) => {
            eprintln!("  FAIL: native-tls could not verify {}:{}: {}", host, port, e);
            false
        }
    }
}

fn live_rustls_native(host: &str, port: u16) -> bool {
    use rustls::pki_types::ServerName;
    use rustls::RootCertStore;
    use std::sync::Arc;
    // rustls-native-certs loads the OS store (the mount)
    let mut roots = RootCertStore::empty();
    let result = rustls_native_certs::load_native_certs();
    if !result.errors.is_empty() || result.certs.is_empty() {
        eprintln!("  FAIL: rustls-native-certs: {:?}", result.errors);
        return false;
    }
    for c in result.certs {
        let _ = roots.add(c);
    }
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = match ServerName::try_from(host.to_string()) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("  FAIL: bad server name {}", host);
            return false;
        }
    };
    let mut conn = match rustls::ClientConnection::new(Arc::new(config), server) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("  FAIL: rustls client: {}", e);
            return false;
        }
    };
    match std::net::TcpStream::connect((host, port)) {
        Ok(mut sock) => {
            // complete the TLS handshake against the socket; a bad/missing
            // root store fails here with a certificate error
            match conn.complete_io(&mut sock) {
                Ok(_) => {
                    println!("  ok: rustls (native roots = the mount) verified {}:{}", host, port);
                    true
                }
                Err(e) => {
                    eprintln!("  FAIL: rustls handshake to {}:{}: {}", host, port, e);
                    false
                }
            }
        }
        Err(e) => {
            eprintln!("  FAIL: TCP to {}:{}: {}", host, port, e);
            false
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let offline = args.iter().any(|a| a == "--offline");
    let expect_pref = args.iter().any(|a| a == "--expect-pre-fix");
    let expect_clean = !expect_pref;
    let bundle = env::var("EMUDHRA_DEFAULT_BUNDLE")
        .unwrap_or_else(|_| "/etc/ssl/certs/ca-certificates.crt".to_string());
    // --good URL wins over the env var (found by review, 2026-11-24:
    // the header documented `--good` but main() never parsed it). The
    // env var is shared with the Python verifier, which accepts full
    // URLs — so strip the scheme AND any path/port, not just https://
    // (a trailing slash or path made TcpStream::connect fail and the
    // online check reported FAIL on a healthy store).
    let flag_good = args
        .iter()
        .position(|a| a == "--good")
        .and_then(|i| args.get(i + 1))
        .cloned();
    let good = flag_good
        .or_else(|| env::var("EMUDHRA_VERIFY_GOOD_URL").ok())
        .unwrap_or_else(|| "letsencrypt.org".to_string());
    let good = good
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("letsencrypt.org")
        .split(':')
        .next()
        .unwrap_or("letsencrypt.org")
        .to_string();

    let mut ok = true;
    ok = check_bundle_clean(&bundle, expect_clean) && ok;
    if !offline {
        ok = live_native_tls(&good, 443) && ok;
        ok = live_rustls_native(&good, 443) && ok;
    }
    if !ok {
        std::process::exit(1);
    }
    println!("rust verifier: PASS");
}
