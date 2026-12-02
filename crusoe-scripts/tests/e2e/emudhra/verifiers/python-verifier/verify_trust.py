#!/usr/bin/env python3
"""Language-level trust-store verifier for the CMK add-on eMudhra CA fix.

Python tier: Python's ssl module and requests/urllib3 read trust from TWO
different places, and the fix must handle both:

  1. ssl.create_default_context() — the OpenSSL default verify paths. On
     the CMK add-on images that is /etc/ssl/certs/ca-certificates.crt,
     which the fix's volume mount replaces. This is the stdlib path
     (urllib, http.client, aiohttp's ssl_context=None default, ...).
  2. requests' default — the certifi bundle inside site-packages
     (certifi/cacert.pem). The /etc/ssl/certs mount does NOT redirect this;
     fixing it needs the extended in-place patch (init container that
     rewrites certifi's cacert.pem too).

This verifier checks both the way the add-ons use them: bundle contents
(none of the four distrusted roots) and, when online, a real HTTPS fetch
through each path. It runs INSIDE the target image (python3 present).

Usage:
    python3 verify_trust.py               # full check (offline bundle + live fetch)
    python3 verify_trust.py --offline    # bundle checks only
    python3 verify_trust.py --bundle P    # check one specific bundle file

Exit 0 = pass, 1 = any failure.
"""
import argparse
import os
import re
import ssl
import subprocess
import sys
import tempfile

DISTRUSTED = [
    "emSign ECC Root CA - G3",
    "AAA Certificate Services",
    "emSign Root TLS CA - G3",
    "emSign Root CS CA - G3",
]

GOOD_URL = os.environ.get("EMUDHRA_VERIFY_GOOD_URL", "https://letsencrypt.org")

CERTIFI_PATH = None
try:
    import certifi
    CERTIFI_PATH = certifi.where()
except ImportError:
    pass


def bundle_subjects(path):
    """Subject line of every certificate in a PEM bundle, via openssl.

    ONE openssl process for the whole bundle (found by review,
    2026-11-24: one fork per PEM block meant ~140 processes per run,
    under qemu emulation inside docker --platform linux/amd64 on arm64
    laptops — tens of ms each, several runs per matrix cell). The
    block count is compared against the subject count so a silently
    dropped cert still fails (the zero-certs rule below and the rust
    verifier's subjects.is_empty() guard)."""
    try:
        data = open(path, "rb").read()
    except OSError as e:
        print(f"  FAIL: cannot read {path}: {e}")
        return None
    blocks = re.findall(
        rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", data, re.S
    )
    if not blocks:
        return []
    # a missing openssl CLI is TOOLING, not a verdict (found by
    # review, 2026-11-25: the harness maps rc 1 to the DIRTY verdict,
    # so a FileNotFoundError traceback on an image with python3 but no
    # openssl was reported as "the collector still trusts the
    # distrusted roots". Exit 2 is the tooling code the harness
    # already understands.)
    try:
        p = subprocess.run(
            ["openssl", "crl2pkcs7", "-nocrl", "-certfile", path],
            capture_output=True,
            check=False,
        )
    except (FileNotFoundError, OSError) as e:
        print(f"  TOOLING: openssl CLI not available ({e}); the bundle was not parsed")
        sys.exit(2)
    if p.returncode != 0:
        # fall back to the per-block form (a bundle the one-shot
        # pipeline cannot parse must still be checked, not passed).
        # SAME count rule as the fast path (found by review, 2026-11-24:
        # the fallback is exactly the path taken when a block fails to
        # parse, and it silently returned only the blocks that did —
        # if the dropped block was a distrusted root, the bundle read
        # as clean)
        subjects = []
        for block in blocks:
            try:
                q = subprocess.run(
                    ["openssl", "x509", "-noout", "-subject"],
                    input=block,
                    capture_output=True,
                    check=False,
                )
            except (FileNotFoundError, OSError) as e:
                print(f"  TOOLING: openssl CLI not available ({e}); the bundle was not parsed")
                sys.exit(2)
            if q.returncode == 0:
                subjects.append(q.stdout.decode(errors="replace").strip())
        if len(subjects) != len(blocks):
            print(
                f"  FAIL: parsed {len(subjects)} subjects from "
                f"{len(blocks)} certificates in {path}"
            )
            return None
        return subjects
    try:
        q = subprocess.run(
            ["openssl", "pkcs7", "-print_certs", "-noout"],
            input=p.stdout,
            capture_output=True,
            check=False,
        )
    except (FileNotFoundError, OSError) as e:
        print(f"  TOOLING: openssl CLI not available ({e}); the bundle was not parsed")
        sys.exit(2)
    subjects = [
        ln.strip()
        for ln in q.stdout.decode(errors="replace").splitlines()
        if ln.strip().startswith("subject=")
    ]
    if len(subjects) != len(blocks):
        # a cert was silently dropped: report the shortfall, do not
        # pass a bundle that only partially parsed
        print(
            f"  FAIL: parsed {len(subjects)} subjects from {len(blocks)} "
            f"certificates in {path}"
        )
        return None
    return subjects


def bundle_cert_count(path):
    """Number of PEM blocks in a bundle file, without openssl.

    Used for the "too few CAs" sanity check: reading the file directly
    is independent of OpenSSL's lazy capath loading (see main)."""
    try:
        data = open(path, "rb").read()
    except OSError:
        return 0
    return len(re.findall(
        rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", data, re.S
    ))


def check_bundle_clean(path, expect_clean=True):
    subjects = bundle_subjects(path)
    if subjects is None:
        return False
    if not subjects:
        # zero parsed certs is a FAIL, not a pass (found by review,
        # 2026-11-24: an empty or unparseable bundle — a macOS Docker
        # mount that came up empty, an openssl that rejects every
        # block, a TRUSTED-only bundle — read as "0 certs, no
        # distrusted roots" and passed. The rust verifier already
        # fails here for the same reason: a silently-dropped cert must
        # not let a dirty bundle pass.)
        print(f"  FAIL: no certificates parsed from {path}")
        return False
    bad = [s for s in subjects for d in DISTRUSTED if d in s]
    if expect_clean and bad:
        print(f"  FAIL: {path} still contains distrusted roots:")
        for b in bad:
            print(f"        {b}")
        return False
    if not expect_clean and not bad:
        print(f"  FAIL: {path} was expected to contain distrusted roots (pre-fix control)")
        return False
    state = "no distrusted roots" if not bad else f"DISTRUSTED: {bad}"
    print(f"  ok: {path}: {len(subjects)} certs, {state}")
    return True


def live_check(context, label):
    """Fetch a real public site through an ssl context; must verify."""
    try:
        import urllib.request
        req = urllib.request.Request(GOOD_URL, method="HEAD")
        r = urllib.request.urlopen(req, timeout=15, context=context)
        print(f"  ok: {label} verifies {GOOD_URL} (HTTP {r.status})")
        return True
    except Exception as e:
        print(f"  FAIL: {label} could not verify {GOOD_URL}: {e}")
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", help="verify this bundle file only")
    ap.add_argument("--offline", action="store_true",
                    help="skip the live HTTPS fetch; bundle checks only")
    ap.add_argument("--expect-pre-fix", action="store_true",
                    help="negative control: bundles should still contain the roots")
    args = ap.parse_args()
    expect_clean = not args.expect_pre_fix
    ok = True

    if args.bundle:
        ok = check_bundle_clean(args.bundle, expect_clean)
    else:
        # ---- Path 1: stdlib ssl (OpenSSL default verify paths = the mount)
        # The x509_ca count is taken from the bundle FILE, not from
        # cert_store_stats() (found by review, 2026-11-25: OpenSSL loads
        # capath certificates lazily, one at a time when a chain needs
        # them, so on images whose trust comes from a capath directory
        # (Debian/Ubuntu slim) cert_store_stats()["x509_ca"] is 0 right
        # after the context is created and the check failed a correct
        # image. Counting the PEM blocks in the bundle file is layout-
        # independent; the live fetch below stays the real signal.)
        default_bundle = os.environ.get("EMUDHRA_DEFAULT_BUNDLE",
                                        "/etc/ssl/certs/ca-certificates.crt")
        bundle_count = bundle_cert_count(default_bundle)
        print(f"stdlib ssl default context: {bundle_count} certs in {default_bundle}")
        if bundle_count < 100:
            print("  FAIL: OpenSSL default trust has too few CAs; mount missing?")
            ok = False
        # the trust store ssl ACTUALLY loads (found by review,
        # 2026-11-25: on capath images set_default_verify_paths() reads
        # capath=/usr/lib/ssl/certs hash links, never the
        # ca-certificates.crt bundle — so a fix that replaced only the
        # bundle file passed this check while ssl still trusted a
        # distrusted root through a stale hash link. Check every file
        # the default verify paths name: the cafile when it exists,
        # and every PEM in the capath directory.)
        #
        # The per-file openssl forks are avoided by concatenating every
        # checked file into ONE temp bundle and running the existing
        # one-pipeline check on it (found by review, 2026-11-25: a
        # check_bundle_clean call per capath file meant ~280 emulated
        # openssl forks per run — double the count the one-pipeline
        # bundle_subjects fix removed — and --expect-pre-fix failed on
        # every capath image, because each of the ~140 single-cert
        # files without a distrusted root tripped the per-file
        # "expected to contain distrusted roots" FAIL. The store is
        # checked as a WHOLE: one subject list, one clean/dirty
        # verdict.)
        paths = ssl.get_default_verify_paths()
        checked = set()
        if paths.cafile and os.path.exists(paths.cafile):
            checked.add(os.path.realpath(paths.cafile))
        if os.path.exists(default_bundle):
            checked.add(os.path.realpath(default_bundle))
        if paths.capath and os.path.isdir(paths.capath):
            for fn in sorted(os.listdir(paths.capath)):
                fp = os.path.join(paths.capath, fn)
                if os.path.isfile(fp) and bundle_cert_count(fp) > 0:
                    checked.add(os.path.realpath(fp))
        if not checked:
            print("  FAIL: no default trust store found (no cafile, no capath)")
            ok = False
        else:
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as tf:
                for real in sorted(checked):
                    try:
                        tf.write(open(real, "rb").read())
                    except OSError:
                        pass
                store_path = tf.name
            try:
                ok = check_bundle_clean(store_path, expect_clean) and ok
            finally:
                os.unlink(store_path)
        if not args.offline:
            ctx = ssl.create_default_context()
            ok = live_check(ctx, "stdlib ssl") and ok

        # ---- Path 2: certifi (requests' trust — needs the extended patch)
        if CERTIFI_PATH:
            ok = check_bundle_clean(CERTIFI_PATH, expect_clean) and ok
            if not args.offline:
                cctx = ssl.create_default_context(cafile=CERTIFI_PATH)
                ok = live_check(cctx, "certifi") and ok
        else:
            print("  note: certifi not installed in this interpreter")

    if not ok:
        sys.exit(1)
    print("python verifier: PASS")


if __name__ == "__main__":
    main()
