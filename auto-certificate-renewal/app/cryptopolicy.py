"""ACR crypto policy (NIST SP 800-57 Pt1 r5, SP 800-131A r2, SP 800-52 r2; FIPS 140-3 approved algorithms).

- Key types: the encryption levels in app/levels.py: ECDSA P-256 (default), P-384, P-521, RSA 3072/4096 with SHA-256/384/512,
  ML-DSA-44/65/87 (FIPS 204). RSA-2048 is allowed only as a flagged
  per-certificate exception for a device that cannot use anything stronger (it is still 112-bit and
  acceptable through 2030 per SP 800-131A, but ACR does not choose it by default).
- Signatures/hashes: SHA-256 or stronger (SHA-384 with P-384). SHA-1 and MD5 are flagged everywhere.
- TLS: 1.2 and 1.3 only, SP 800-52r2 suites (ECDHE with AES-GCM; TLS 1.3 AES-GCM suites).
- PKCS#12: PBES2 / PBKDF2-HMAC-SHA256 / AES-256-CBC with an HMAC-SHA256 MAC; legacy 3DES/SHA-1 only when a
  device adapter declares it cannot import modern PKCS#12, and every such export is logged.
- At rest: AES-256-GCM (see vault.py).
- Public TLS lifetimes follow CA/Browser Forum Ballot SC-081v3 (200 / 100 / 47 days).
"""
import datetime as _dt
import hashlib
import os
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa

from . import levels as _levels

DEFAULT_KEY = "ec256"
# Every encryption level except the baseline RSA-2048 (see app/levels.py; ML-DSA = FIPS 204, P-521 = FIPS 186-5).
APPROVED_KEYS = tuple(k for k, lv in _levels.LEVELS.items() if lv.policy != "exception")
EXCEPTION_KEYS = tuple(k for k, lv in _levels.LEVELS.items() if lv.policy == "exception")

TLS12_CIPHERS = ":".join([
    "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256",
    "DHE-RSA-AES256-GCM-SHA384", "DHE-RSA-AES128-GCM-SHA256",
])
TLS13_OK = {"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_AES_128_CCM_SHA256"}
WEAK_CIPHER_WORDS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "anon", "CHACHA20")

# CA/B Forum SC-081v3: max validity of publicly-trusted TLS certificates by issue date
CABF_SCHEDULE = [(_dt.date(2029, 3, 15), 47), (_dt.date(2027, 3, 15), 100), (_dt.date(2026, 3, 15), 200)]


def cabf_max_days(issued: _dt.date) -> int:
    for start, days in CABF_SCHEDULE:
        if issued >= start:
            return days
    return 398


def check_key_type(key_type: str, allow_exception: bool = False) -> str | None:
    """Returns None if fine, a warning string for an allowed exception, raises for anything else."""
    if key_type in APPROVED_KEYS:
        return None
    if key_type in EXCEPTION_KEYS and allow_exception:
        return f"{key_type} is a vendor-limit exception (112-bit security); prefer ec256/ec384/rsa3072"
    raise ValueError(f"key type {key_type!r} is not allowed by policy; use one of {APPROVED_KEYS}"
                     + (" (rsa2048 only as a flagged device exception)" if key_type in EXCEPTION_KEYS else ""))


def server_context(cert, key) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(TLS12_CIPHERS)
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_CIPHER_SERVER_PREFERENCE
    ctx.load_cert_chain(cert, key)
    return ctx


def client_context(verify: bool | str = True, cadata: str | None = None) -> ssl.SSLContext:
    """Outbound TLS to devices and CAs: TLS 1.2+ with 800-52r2 suites. verify=False only for lab devices
    that still present a self-signed certificate (ACR's job is to replace it). cadata (PEM) trusts only that CA
    (for example a Kubernetes cluster CA) instead of the system store, and always verifies."""
    if cadata:
        verify = True
    ctx = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None, cadata=cadata or None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(TLS12_CIPHERS)
    if verify is False:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def assess_cert(pem: bytes | str, public: bool | None = None) -> list[str]:
    """Policy findings for one certificate (empty list = compliant)."""
    if isinstance(pem, str):
        pem = pem.encode()
    out = []
    try:
        c = x509.load_pem_x509_certificate(pem)
    except Exception:
        return ["certificate could not be parsed"]
    k = c.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        if k.key_size < 2048:
            out.append(f"weak key: RSA-{k.key_size} (disallowed, SP 800-131A)")
        elif k.key_size < 3072:
            out.append("RSA-2048: allowed through 2030 only (SP 800-131A); ACR policy prefers P-256/P-384 or RSA-3072+")
    elif isinstance(k, ec.EllipticCurvePublicKey):
        if k.curve.name not in ("secp256r1", "secp384r1", "secp521r1"):
            out.append(f"curve {k.curve.name} is not a NIST-approved curve")
    elif isinstance(k, dsa.DSAPublicKey):
        out.append("DSA key: no longer approved for signature generation (FIPS 186-5)")
    elif isinstance(k, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        pass  # approved in FIPS 186-5
    try:
        algo = getattr(c.signature_hash_algorithm, "name", "") or ""
    except Exception:  # ML-DSA and other algorithms without a separate digest
        algo = ""
    if algo in ("sha1", "md5", "md2"):
        out.append(f"signed with {algo.upper()} (disallowed, SP 800-131A)")
    now = _dt.datetime.now(_dt.timezone.utc)
    if c.not_valid_after_utc < now:
        out.append("expired")
    elif (c.not_valid_after_utc - now).days < 14:
        out.append(f"expires in {(c.not_valid_after_utc - now).days} days")
    life = (c.not_valid_after_utc - c.not_valid_before_utc).days
    self_signed = c.issuer == c.subject
    if public is None:
        public = not self_signed and not _is_ca(c)
    if public and not _is_ca(c):
        limit = cabf_max_days(c.not_valid_before_utc.date())
        if life > limit + 1:
            out.append(f"lifetime {life} days exceeds the {limit}-day CA/B Forum limit for its issue date (fine for a private CA)")
    if self_signed and not _is_ca(c):
        out.append("self-signed (browsers and automation cannot validate it)")
    return out


def _is_ca(c) -> bool:
    try:
        return c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def probe_tls(host: str, port: int, server_name: str | None = None, timeout=8) -> dict:
    """What does a bound service negotiate? Tries TLS 1.3, 1.2, then checks whether 1.0/1.1 or weak
    suites are still accepted. Findings are listed in 'issues'."""
    res = {"host": host, "port": port, "issues": [], "accepted": {}}
    for name, ver in (("TLSv1.3", ssl.TLSVersion.TLSv1_3), ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
                      ("TLSv1.1", ssl.TLSVersion.TLSv1_1), ("TLSv1.0", ssl.TLSVersion.TLSv1)):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            if ver < ssl.TLSVersion.TLSv1_2:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            res["accepted"][name] = None  # this client's OpenSSL cannot even offer it
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=server_name or host) as t:
                res["accepted"][name] = t.cipher()[0]
                if name == "TLSv1.3" or "leaf_sha256" not in res:
                    res["leaf_sha256"] = hashlib.sha256(t.getpeercert(binary_form=True)).hexdigest()
        except (OSError, ssl.SSLError):
            res["accepted"][name] = False
    for name in ("TLSv1.0", "TLSv1.1"):
        if res["accepted"].get(name):
            res["issues"].append(f"{name} still accepted (SP 800-52r2 requires 1.2+)")
    c12 = res["accepted"].get("TLSv1.2")
    if c12 and any(w in c12 for w in WEAK_CIPHER_WORDS):
        res["issues"].append(f"TLS 1.2 negotiated non-approved suite {c12}")
    if c12 and not c12.startswith(("ECDHE", "DHE")) and "TLS_" not in c12:
        res["issues"].append(f"TLS 1.2 suite {c12} has no forward secrecy (static RSA)")
    weak = _weak_suite_accepted(host, port, server_name, timeout)
    if weak:
        res["issues"].append(f"server accepts non-approved suite {weak}")
    if not res["accepted"].get("TLSv1.2") and not res["accepted"].get("TLSv1.3"):
        res["issues"].append("no TLS 1.2/1.3 handshake succeeded")
    return res


def _weak_suite_accepted(host, port, sni, timeout):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.set_ciphers("AES128-SHA:AES256-SHA:DES-CBC3-SHA:RC4:@SECLEVEL=0")
    except ssl.SSLError:
        return None
    try:
        with socket.create_connection((host, port), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=sni or host) as t:
            return t.cipher()[0]
    except (OSError, ssl.SSLError):
        return None


# ---------------- FIPS status and power-on self-tests ----------------

def fips_status() -> dict:
    out = {"kernel_fips": None, "openssl_fips": None, "openssl_version": ssl.OPENSSL_VERSION}
    try:
        out["kernel_fips"] = open("/proc/sys/crypto/fips_enabled").read().strip() == "1"
    except OSError:
        pass
    try:
        from cryptography.hazmat.bindings._rust import openssl as rust_openssl
        out["openssl_fips"] = bool(rust_openssl.is_fips_enabled())
        out["cryptography_openssl"] = rust_openssl.openssl_version_text()
    except Exception:
        pass
    out["mode"] = os.environ.get("ACR_FIPS_MODE", "prefer")  # off | prefer | require
    out["validated"] = bool(out["kernel_fips"] and out["openssl_fips"])
    return out


def self_test() -> dict:
    """Known-answer and pairwise tests for the algorithms ACR uses (run at start, shown on About)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    results = {}
    try:
        h = hashes.Hash(hashes.SHA256())
        h.update(b"abc")
        results["SHA-256 KAT"] = h.finalize().hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    except Exception:
        results["SHA-256 KAT"] = False
    try:
        h = hashes.Hash(hashes.SHA384())
        h.update(b"abc")
        results["SHA-384 KAT"] = h.finalize().hex().startswith("cb00753f45a35e8bb5a03d699ac65007")
    except Exception:
        results["SHA-384 KAT"] = False
    try:  # NIST GCM test vector (key 0^256, iv 0^96, pt 0^128)
        ct = AESGCM(bytes(32)).encrypt(bytes(12), bytes(16), None)
        results["AES-256-GCM KAT"] = ct.hex() == "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
    except Exception:
        results["AES-256-GCM KAT"] = False
    for name, curve in (("ECDSA P-256 pairwise", ec.SECP256R1()), ("ECDSA P-384 pairwise", ec.SECP384R1())):
        try:
            k = ec.generate_private_key(curve)
            sig = k.sign(b"acr", ec.ECDSA(hashes.SHA256()))
            k.public_key().verify(sig, b"acr", ec.ECDSA(hashes.SHA256()))
            results[name] = True
        except Exception:
            results[name] = False
    try:
        from cryptography.hazmat.primitives.asymmetric import padding
        k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        sig = k.sign(b"acr", padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH), hashes.SHA256())
        k.public_key().verify(sig, b"acr", padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH), hashes.SHA256())
        results["RSA-3072 PSS pairwise"] = True
    except Exception:
        results["RSA-3072 PSS pairwise"] = False
    return {"ok": all(results.values()), "tests": results, "ran": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")}


def assess_fields(key: str = "", sig: str = "", not_after: str = "") -> list[str]:
    """Findings when a device reports certificate facts but not the certificate itself."""
    out = []
    k = (key or "").lower()
    import re
    m = re.search(r"rsa\D*(\d{3,4})", k)
    if m and int(m.group(1)) < 2048:
        out.append(f"weak key: RSA-{m.group(1)} (disallowed, SP 800-131A)")
    elif m and int(m.group(1)) < 3072:
        out.append("RSA-2048: allowed through 2030 only (SP 800-131A); ACR policy prefers P-256/P-384 or RSA-3072+")
    if (sig or "").lower().replace("-", "") in ("sha1", "md5"):
        out.append(f"signed with {sig.upper()} (disallowed, SP 800-131A)")
    try:
        d = _dt.datetime.fromisoformat(not_after)
        d = d if d.tzinfo else d.replace(tzinfo=_dt.timezone.utc)
        left = (d - _dt.datetime.now(_dt.timezone.utc)).days
        if left < 0:
            out.append("expired")
        elif left < 14:
            out.append(f"expires in {left} days")
    except Exception:
        pass
    return out
