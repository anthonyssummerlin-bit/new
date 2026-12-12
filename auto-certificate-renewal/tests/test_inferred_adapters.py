"""Inferred adapters: mocked HTTP checks that the documented calls are sent. This does NOT prove a real device accepts them."""
import json

import httpx
import pytest

from app.adapters import REGISTRY
from app.adapters.inferred import INFERRED
from app import certs
from app.issuers.localca import LocalCaIssuer


@pytest.fixture(autouse=True)
def _cfg(cfg):
    global CFG
    CFG = cfg


def _bundle(key_type="rsa3072"):
    iss = LocalCaIssuer("lab", {"days": 30}, {}, CFG, lambda s: None)
    key = certs.new_key(key_type)
    out = iss.issue(certs.make_csr(key, "t.example.test", ["t.example.test"]), ["t.example.test"])
    return certs.Bundle("acr-t-v1", out.cert_pem, out.chain_pem, certs.key_pem(key))


class Rec:
    def __init__(self, routes):
        self.calls, self.routes = [], routes

    def __call__(self, req: httpx.Request):
        body = req.content.decode() if req.content else ""
        self.calls.append((req.method, req.url.path, dict(req.url.params), body))
        for (m, frag), resp in self.routes.items():
            if req.method == m and frag in req.url.path:
                status, j = resp(req) if callable(resp) else resp
                return httpx.Response(status, json=j)
        return httpx.Response(200, json={})


def mk(kind, routes, settings=None, creds=None):
    rec = Rec(routes)
    ad = REGISTRY[kind]("dev.example.test", creds=creds or {"username": "u", "password": "p"},
                        settings={"_transport": httpx.MockTransport(rec), **(settings or {})}, log=lambda *a: None)
    return ad, rec


def test_all_inferred_are_marked_untested_with_citations():
    live = []
    for c in INFERRED:
        if c.cap.status == "live-verified":
            live.append(c.cap.kind)
            assert "untested" not in c.cap.label.lower()
            assert not any(str(l).startswith("UNTESTED") for l in c.cap.limitations)
            assert any(l.startswith("Docs: http") for l in c.cap.limitations), c.cap.kind
            continue
        assert c.cap.status == "inferred" and "untested" in c.cap.label
        assert c.cap.limitations[0].startswith("UNTESTED")
        assert any(l.startswith("Docs: http") for l in c.cap.limitations), c.cap.kind
    assert "cisco-aci" in live


def test_netscaler_rotates_existing_certkey_and_saves():
    b = _bundle()
    ad, rec = mk("netscaler", {("GET", "/sslcertkey/"): (200, {"sslcertkey": [{"certkey": "gw", "cert": "old.crt"}]})}, {"certkey": "gw"})
    ad.install(b)
    prev = ad.bind(b.name, {})
    ad.commit()
    posts = [(m, p, q.get("action")) for m, p, q, _ in rec.calls if m == "POST"]
    assert ("POST", "/nitro/v1/config/systemfile", None) in posts
    assert ("POST", "/nitro/v1/config/sslcertkey", "update") in posts
    assert ("POST", "/nitro/v1/config/nsconfig", "save") in posts
    assert prev == "file:old.crt"
    upd = next(json.loads(bd) for m, p, q, bd in rec.calls if q.get("action") == "update")
    assert upd["sslcertkey"]["cert"] == f"{b.name}.crt" and upd["sslcertkey"]["nodomaincheck"] is True


def test_vcenter_replaces_machine_ssl():
    b = _bundle()
    ad, rec = mk("vcenter", {("POST", "/api/session"): (201, "sess-1")})
    ad.install(b)
    ad.bind(b.name, {})
    m, p, _, body = rec.calls[-1]
    assert (m, p) == ("PUT", "/api/vcenter/certificate-management/vcenter/tls")
    j = json.loads(body)
    assert "BEGIN CERTIFICATE" in j["cert"] and "PRIVATE KEY" in j["key"]


def test_ontap_creates_and_binds_cluster_cert():
    b = _bundle()
    ad, rec = mk("netapp-ontap", {("GET", "/api/security/certificates"): (200, {"records": [{"uuid": "u-1"}]}),
                                  ("GET", "/api/cluster"): (200, {"certificate": {"uuid": "old"}})})
    ad.install(b)
    assert ad.bind(b.name, {}) == "old"
    assert ("PATCH", "/api/cluster") in [(m, p) for m, p, *_ in rec.calls]


def test_scm_token_import_push():
    b = _bundle()
    ad, rec = mk("strata-cloud-manager", {("POST", "/oauth2/access_token"): (200, {"access_token": "t"})},
                 creds={"client_id": "c", "client_secret": "s", "tsg_id": "123"})
    ad.install(b)
    ad.commit("x")
    paths = [p for _, p, *_ in rec.calls]
    assert "/sse/config/v1/certificates:import" in paths and "/sse/config/v1/config-versions/candidate:push" in paths


def test_checkpoint_login_add_publish():
    b = _bundle()
    ad, rec = mk("checkpoint", {("POST", "/login"): (200, {"sid": "s"}), ("POST", "/show-server-certificate"): (404, {})})
    ad.install(b)
    ad.commit()
    paths = [p for _, p, *_ in rec.calls]
    assert "/web_api/add-server-certificate" in paths and "/web_api/publish" in paths


def test_kubernetes_secret_update_and_rollback():
    b = _bundle()
    state = {"type": "kubernetes.io/tls", "data": {"tls.crt": "b2xk", "extra": "eA=="},
             "metadata": {"resourceVersion": "7", "labels": {"app": "web"},
                          "annotations": {"keep.me/x": "1", "acr.io/sha256": "oldsha"},
                          "ownerReferences": [{"kind": "Certificate", "name": "web", "uid": "u1"}],
                          "finalizers": ["example.com/f"], "managedFields": [{"manager": "kubectl"}]}}
    ad, rec = mk("kubernetes", {("GET", "/secrets/web"): (200, json.loads(json.dumps(state)))}, {"namespace": "apps"}, creds={"token": "x"})
    ad.install(b)
    prev = ad.bind(b.name, {"secret": "web"})
    assert prev.startswith("secret-data")
    put = json.loads([bd for m, p, q, bd in rec.calls if m == "PUT"][0])
    md = put["metadata"]
    assert put["type"] == "kubernetes.io/tls" and md["resourceVersion"] == "7"
    assert md["labels"] == {"app": "web"} and md["annotations"]["keep.me/x"] == "1"
    assert md["annotations"]["acr.io/sha256"] == b.sha256 and md["ownerReferences"][0]["uid"] == "u1"
    assert md["finalizers"] == ["example.com/f"] and "managedFields" not in md
    assert put["data"]["extra"] == "eA==" and put["data"]["tls.crt"] != "b2xk"
    ad.rollback(prev, {"secret": "web"})
    back = json.loads([bd for m, p, q, bd in rec.calls if m == "PUT"][-1])
    assert back["data"] == state["data"] and back["metadata"]["annotations"]["acr.io/sha256"] == "oldsha"
    assert back["metadata"]["labels"] == {"app": "web"} and "acr.io/version" not in back["metadata"]["annotations"]


def test_kubernetes_refuses_non_tls_secret_type():
    ad, rec = mk("kubernetes", {("GET", "/secrets/web"): (200, {"type": "Opaque", "metadata": {"resourceVersion": "1"}})},
                 {"namespace": "apps"}, creds={"token": "x"})
    b = _bundle()
    ad.install(b)
    with pytest.raises(Exception, match="kubernetes.io/tls"):
        ad.bind(b.name, {"secret": "web"})
    assert not [c for c in rec.calls if c[0] == "PUT"]


def test_kubernetes_first_create_rollback_deletes_only_acr_secret():
    b = _bundle()
    created = {}

    def get(req):
        return (200, created["obj"]) if created else (404, {"kind": "Status"})

    def post(req):
        created["obj"] = json.loads(req.content)
        return 201, created["obj"]
    ad, rec = mk("kubernetes", {("GET", "/secrets/web"): get, ("POST", "/secrets"): post, ("DELETE", "/secrets/web"): (200, {})},
                 {"namespace": "apps"}, creds={"token": "x"})
    ad.install(b)
    prev = ad.bind(b.name, {"secret": "web"})
    assert prev == f"secret-created:{b.sha256}"
    ad.rollback(prev, {"secret": "web"})
    assert ("DELETE", "/api/v1/namespaces/apps/secrets/web") in [(m, p) for m, p, *_ in rec.calls]
    # someone else replaced it since: refuse to delete
    created["obj"]["metadata"]["annotations"]["acr.io/sha256"] = "other"
    n = len([c for c in rec.calls if c[0] == "DELETE"])
    with pytest.raises(Exception, match="changed since ACR created it"):
        ad.rollback(prev, {"secret": "web"})
    assert len([c for c in rec.calls if c[0] == "DELETE"]) == n


def test_kubernetes_manual_rollback_without_run_state_is_an_error_not_a_noop():
    ad, _ = mk("kubernetes", {}, {"namespace": "apps"}, creds={"token": "x"})
    with pytest.raises(Exception, match="redeploy"):
        ad.rollback("secret-data:abc", {"secret": "web"})


def test_kubernetes_bound_ok_reads_secret_back_without_tls_port():
    import base64 as b64
    b, other = _bundle(), _bundle()
    for bundle, want in ((b, True), (other, False)):
        st = {"data": {"tls.crt": b64.b64encode(b.fullchain_pem()).decode()}, "metadata": {}}
        ad, rec = mk("kubernetes", {("GET", "/secrets/web"): (200, st)}, {"namespace": "apps"}, creds={"token": "x"})
        assert ad.bound_ok(bundle, {"secret": "web"}) is want
    ad, _ = mk("kubernetes", {("GET", "/secrets/web"): (200, {"data": {}})}, {}, creds={"token": "x"})
    assert ad.bound_ok(b, {"secret": "web"}) is False


def test_kubernetes_bound_ok_uses_served_port_and_tls_host(monkeypatch):
    import app.adapters.inferred as inf
    seen = {}

    def fake(host, port, sni=None, timeout=15):
        seen.update(host=host, port=port, sni=sni)
        return "abc"
    monkeypatch.setattr(inf, "tls_leaf_sha256", fake)
    ad = REGISTRY["kubernetes"]("api.example.test", creds={"token": "x"},
                                settings={"tls_port": 9446, "tls_host": "app.example.test", "sni": "acr-k8s.lab.example"}, log=lambda *a: None)
    class B: sha256 = "abc"
    assert ad.bound_ok(B, {"secret": "web"}) is True
    assert seen == {"host": "app.example.test", "port": 9446, "sni": "acr-k8s.lab.example"}


def test_kubernetes_ca_pem_is_used_for_api_tls(tmp_path):
    import ssl
    from app.cryptopolicy import client_context
    b = _bundle()
    ca_pem = b.chain_pem.decode()
    ctx = client_context(False, cadata=ca_pem)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert len(ctx.get_ca_certs()) == 1  # only the cluster CA, not the system store
    ad = REGISTRY["kubernetes"]("api.example.test", creds={"token": "x", "ca_pem": ca_pem}, settings={}, log=lambda *a: None)
    seen = {}
    real = client_context

    def spy(verify, cadata=None):
        seen["cadata"] = cadata
        return real(verify, cadata)
    import app.adapters.inferred as inf
    old = inf.client_context
    inf.client_context = spy
    try:
        ad._c()
    finally:
        inf.client_context = old
    assert seen["cadata"] and "BEGIN CERTIFICATE" in seen["cadata"]


def test_haproxy_combined_pem_and_tomcat_needs_password():
    b = _bundle()
    h = REGISTRY["haproxy"]("h", settings={})
    (path, data, mode), = h._files(b)
    assert b"BEGIN CERTIFICATE" in data and b"PRIVATE KEY" in data and mode == "600"
    with pytest.raises(Exception):
        REGISTRY["tomcat"]("h", creds={}, settings={})._files(b)
    (p, ks, _), = REGISTRY["tomcat"]("h", creds={"keystore_password": "test-only"}, settings={})._files(b)
    from cryptography.hazmat.primitives.serialization import pkcs12
    assert pkcs12.load_key_and_certificates(ks, b"test-only")[1].fingerprint(__import__("cryptography").hazmat.primitives.hashes.SHA256()).hex() == b.sha256
    assert pkcs12.load_pkcs12(ks, b"test-only").cert.friendly_name == b"acr"
    (p, ks, mode), = REGISTRY["tomcat"]("h", creds={"keystore_password": "test-only"}, settings={"alias": "https"})._files(b)
    assert mode == "600" and pkcs12.load_pkcs12(ks, b"test-only").cert.friendly_name == b"https"


def test_tomcat_installed_ok_reads_pkcs12_and_file_owner_flags():
    b = _bundle()
    ad = REGISTRY["tomcat"]("h", creds={"keystore_password": "test-only"}, settings={"file_owner": "tomcat-acr"})
    (_p, ks, _mode), = ad._files(b)
    ad._read_bytes = lambda path, data=ks: data if path.endswith(".acr-new") or path.endswith(".p12") else b""
    assert ad.installed_ok(b) is True
    ad._read_bytes = lambda path: b"not-a-keystore"
    assert ad.installed_ok(b) is False
    ad2 = REGISTRY["tomcat"]("h", creds={}, settings={})
    ad2._read_bytes = lambda path, data=ks: data
    assert ad2.installed_ok(b) is False
    assert ad._install_flags("600") == "-m 600 -o tomcat-acr -g tomcat-acr"
    assert REGISTRY["tomcat"]("h", settings={"file_owner": "tomcat-acr:tomcat"})._install_flags("600") == "-m 600 -o tomcat-acr -g tomcat"
    with pytest.raises(Exception):
        REGISTRY["tomcat"]("h", settings={"file_owner": "bad user"})._install_flags("600")


def test_tomcat_bound_ok_uses_tls_port_and_treats_connect_error_as_false(monkeypatch):
    b = _bundle()
    ad = REGISTRY["tomcat"]("h.example.test", creds={"keystore_password": "test-only"}, settings={"tls_port": 9445})
    seen = {}

    def fake(host, port, server_name=None, timeout=15):
        seen["args"] = (host, port, server_name)
        return b.sha256

    monkeypatch.setattr("app.adapters.inferred.tls_leaf_sha256", fake)
    assert ad.bound_ok(b, {"type": "files"}) is True
    assert seen["args"] == ("h.example.test", 9445, None)
    assert ad.bound_ok(b, {"type": "files", "port": 9446, "sni": "tomcat.example.test"}) is True
    assert seen["args"] == ("h.example.test", 9446, "tomcat.example.test")

    def boom(*a, **k):
        raise OSError("connection refused")

    monkeypatch.setattr("app.adapters.inferred.tls_leaf_sha256", boom)
    assert ad.bound_ok(b, {"type": "files", "verify_port": 9445}) is False


def test_haproxy_inventory_reads_pem_path():
    b = _bundle()
    h = REGISTRY["haproxy"]("h", settings={})
    (path, data, _mode), = h._files(b)
    h._read = lambda p, data=data, path=path: data.decode() if p == path else ""
    rows = h.inventory()
    assert len(rows) == 1 and rows[0]["sha256"] == b.sha256 and rows[0]["name"] == path
    empty = REGISTRY["haproxy"]("h", settings={"pem_path": "/no/such.pem"})
    empty._read = lambda p: ""
    assert empty.inventory() == []
    # inherited SshFiles inventory would miss pem_path even when the file is readable
    from app.adapters.sshfiles import SshFiles
    missed = SshFiles("h", settings={})
    missed._read = lambda p, data=data: data.decode()
    assert missed.inventory() == []


def test_mgmt_check_defaults_to_ssh_for_tomcat_and_haproxy():
    import inspect
    from app.service import Service
    src = inspect.getsource(Service._mgmt_check)
    for kind in ("nginx", "apache", "haproxy", "tomcat", "ssh-files"):
        assert f'"{kind}"' in src


def test_cisco_aci_trustpoint_keyring_then_https_rebind_and_rollback(monkeypatch):
    b = _bundle("rsa2048")
    routes = {("POST", "/api/aaaLogin.json"): (200, {"imdata": [{"aaaLogin": {"attributes": {"token": "t"}}}]}),
              ("GET", "/rsKeyRing.json"): (200, {"imdata": [{"commRsKeyRing": {"attributes": {"tnPkiKeyRingName": "default"}}}]}),
              ("GET", "/https.json"): (200, {"imdata": [{"commHttps": {"attributes": {}}}]}),
              ("GET", "/keyring-"): (200, {"imdata": [{"pkiKeyRing": {"attributes": {"cert": b.cert_pem.decode(), "certValidUntil": "2027", "descr": "ACR managed"}}}]})}
    ad, rec = mk("cisco-aci", routes)
    monkeypatch.setattr(ad, "_wait_https", lambda timeout=90: {"sha256": b.sha256, "serial": "1"})
    ad.install(b)
    assert ad.installed_ok(b)
    prev = ad.bind(b.name, {"type": "https-keyring"})
    assert prev == "default"
    posts = [(p, json.loads(body)) for m, p, _, body in rec.calls if m == "POST" and "aaaLogin" not in p]
    assert posts[0][0].startswith("/api/node/mo/uni/userext/pkiext/tp-acr-ca-")
    kr = posts[1][1]["pkiKeyRing"]["attributes"]
    assert posts[1][0] == f"/api/node/mo/uni/userext/pkiext/keyring-{b.name}.json"
    assert kr["keyType"] == "RSA" and kr["modulus"] == "mod2048" and kr["tp"].startswith("acr-ca-") and "BEGIN" in kr["key"]
    https = posts[2][1]["commHttps"]
    assert posts[2][0] == "/api/node/mo/uni/fabric/comm-default/https.json"
    assert https["children"][0]["commRsKeyRing"]["attributes"]["tnPkiKeyRingName"] == b.name
    ad.rollback(prev, {"type": "https-keyring"})
    last = [json.loads(body) for m, p, _, body in rec.calls if m == "POST" and p.endswith("/https.json")][-1]
    assert last["commHttps"]["children"][0]["commRsKeyRing"]["attributes"]["tnPkiKeyRingName"] == "default"
    with pytest.raises(Exception):
        ad.remove("default")
    # RSA-3072 is not a valid APIC key-ring modulus: CA may be imported, but HTTPS is not changed
    b3072 = _bundle("rsa3072")
    ad2, rec2 = mk("cisco-aci", {("POST", "/api/aaaLogin.json"): (200, {"imdata": [{"aaaLogin": {"attributes": {"token": "t"}}}]}),
                                 ("GET", "/keyring-"): (404, {}),
                                 ("GET", "/tp-"): (404, {})})
    ad2.install(b3072)
    with pytest.raises(Exception, match="not on the APIC"):
        ad2.bind(b3072.name, {"type": "https-keyring"})
    assert not any(p.endswith("/https.json") for m, p, *_ in rec2.calls if m == "POST")


def test_cisco_aci_ec256_keyring_uses_prime256v1():
    """APIC rejects eccCurve=secp256r1; the documented value is prime256v1."""
    b = _bundle("ec256")
    routes = {("POST", "/api/aaaLogin.json"): (200, {"imdata": [{"aaaLogin": {"attributes": {"token": "t"}}}]}),
              ("GET", "/rsKeyRing.json"): (200, {"imdata": [{"commRsKeyRing": {"attributes": {"tnPkiKeyRingName": "default"}}}]}),
              ("GET", "/keyring-"): (404, {}),
              ("GET", "/tp-"): (404, {}),
              ("GET", "/pkiKeyRing.json"): (200, {"imdata": []}),
              ("GET", "/pkiTP.json"): (200, {"imdata": []})}
    ad, rec = mk("cisco-aci", routes)
    ad.install(b)
    posts = [json.loads(body) for m, p, _, body in rec.calls if m == "POST" and "keyring-" in p]
    assert posts, "expected a key-ring POST"
    kr = posts[0]["pkiKeyRing"]["attributes"]
    assert kr["keyType"] == "ECC" and kr["modulus"] == "none" and kr["eccCurve"] == "prime256v1"


def _expired_bundle():
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    iss = LocalCaIssuer("lab", {"days": 30}, {}, CFG, lambda s: None)
    ca_key, ca = iss._ca()
    key = certs.new_key("rsa2048")
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired.example.test")]))
         .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=40)).not_valid_after(now - dt.timedelta(days=1))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("expired.example.test")]), critical=False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
         .sign(ca_key, hashes.SHA256()))
    return certs.Bundle("acr-expired-v1", c.public_bytes(serialization.Encoding.PEM),
                        ca.public_bytes(serialization.Encoding.PEM), certs.key_pem(key))




def _selfsigned_bundle(name="acr-ss-v1"):
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    key = certs.new_key("rsa2048")
    now = dt.datetime.now(dt.timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "acr-certauth")])
    c = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj).public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=30))
         .sign(key, hashes.SHA256()))
    return certs.Bundle(name, c.public_bytes(serialization.Encoding.PEM), b"", certs.key_pem(key))

def _aci_routes(extra=None):
    b = _bundle("rsa2048")
    routes = {("POST", "/api/aaaLogin.json"): (200, {"imdata": [{"aaaLogin": {"attributes": {"token": "t"}}}]}),
              ("GET", "/rsKeyRing.json"): (200, {"imdata": [{"commRsKeyRing": {"attributes": {"tnPkiKeyRingName": "default"}}}]}),
              ("GET", "/https.json"): (200, {"imdata": [{"commHttps": {"attributes": {"clientCertAuthState": "disabled"}}}]}),
              ("GET", "/keyring-"): (200, {"imdata": [{"pkiKeyRing": {"attributes": {"cert": b.cert_pem.decode(), "certValidUntil": "2027", "descr": "ACR managed"}}}]}),
              ("GET", "/tp-"): (200, {"imdata": [{"pkiTP": {"attributes": {"certChain": b.chain_pem.decode(), "descr": "ACR managed"}}}]}),
              ("DELETE", "/rsclientCertCA.json"): (200, {}),
              ("DELETE", "/usercert-"): (200, {}),
              ("DELETE", "/tp-"): (200, {}),
              ("GET", "/rsclientCertCA.json"): (200, {"imdata": []}),
              ("GET", "/usercert-"): (404, {})}
    if extra:
        routes.update(extra)
    return b, routes


def test_cisco_aci_refuses_expired_wrong_chain_and_foreign_keyring():
    login = {("POST", "/api/aaaLogin.json"): (200, {"imdata": [{"aaaLogin": {"attributes": {"token": "t"}}}]})}
    # expired leaf: no POST to keyring or https
    ad, rec = mk("cisco-aci", login)
    with pytest.raises(Exception, match="refusing expired"):
        ad.install(_expired_bundle())
    assert not any("keyring-" in p or p.endswith("/https.json") for m, p, *_ in rec.calls if m == "POST")

    # wrong / incomplete chain
    good = _bundle("rsa2048")
    other = _bundle("rsa2048")  # different lab CA instance -> different issuer
    bad = certs.Bundle(good.name, good.cert_pem, other.chain_pem, good.key_pem)
    ad, rec = mk("cisco-aci", login)
    with pytest.raises(Exception, match="not issued by the supplied CA chain"):
        ad.install(bad)
    assert not any("keyring-" in p or "/tp-" in p for m, p, *_ in rec.calls if m == "POST")

    empty = certs.Bundle(good.name, good.cert_pem, b"", good.key_pem)
    ad, rec = mk("cisco-aci", login)
    with pytest.raises(Exception, match="empty or incomplete chain"):
        ad.install(empty)
    assert not any("keyring-" in p for m, p, *_ in rec.calls if m == "POST")

    # foreign (non-ACR) key ring, including factory default
    def foreign(req):
        return 200, {"imdata": [{"pkiKeyRing": {"attributes": {"descr": "manual", "name": "manual-lab"}}}]}
    ad, rec = mk("cisco-aci", {**login, ("GET", "/keyring-manual-lab"): foreign})
    # GET matcher is substring "keyring-" — Rec matches first fragment in path
    ad, rec = mk("cisco-aci", {**login,
                               ("GET", "/keyring-"): (200, {"imdata": [{"pkiKeyRing": {"attributes": {"descr": "manual", "name": "manual-lab"}}}]})})
    man = certs.Bundle("manual-lab", good.cert_pem, good.chain_pem, good.key_pem)
    with pytest.raises(Exception, match="not ACR-managed"):
        ad.install(man)
    assert not any(m == "POST" and "keyring-" in p for m, p, *_ in rec.calls)

    ad, rec = mk("cisco-aci", login)
    with pytest.raises(Exception, match="default"):
        ad.install(certs.Bundle("default", good.cert_pem, good.chain_pem, good.key_pem))


def test_cisco_aci_ca_trust_new_rotate_rollback_and_cert_auth_and_user_cert(monkeypatch):
    b = _bundle("rsa2048")
    b2 = _bundle("rsa2048")
    state = {"tp": {}, "rel": None, "user": None, "https": "disabled"}

    def _tp_name_from(req):
        path = req.url.path
        i = path.rfind("/tp-")
        return path[i+4:].removesuffix(".json") if i >= 0 else ""

    def tp_get(req):
        n = _tp_name_from(req)
        if n not in state["tp"]:
            return 404, {}
        return 200, {"imdata": [{"pkiTP": {"attributes": {"name": n, "certChain": state["tp"][n], "descr": "ACR managed"}}}]}

    def tp_post(req):
        body = json.loads(req.content.decode() or "{}")
        n = body["pkiTP"]["attributes"]["name"]
        state["tp"][n] = body["pkiTP"]["attributes"]["certChain"]
        return 200, {}

    def rel_get(req):
        if not state["rel"]:
            return 200, {"imdata": []}
        return 200, {"imdata": [{"commRsClientCertCA": {"attributes": state["rel"]}}]}

    def user_get(req):
        if not state["user"]:
            return 404, {}
        return 200, {"imdata": [{"aaaUserCert": {"attributes": {"data": state["user"]}}}]}

    def https_post(req):
        body = json.loads(req.content.decode() or "{}")
        https = body.get("commHttps") or {}
        if "clientCertAuthState" in (https.get("attributes") or {}):
            state["https"] = https["attributes"]["clientCertAuthState"]
        for ch in https.get("children") or []:
            if "commRsClientCertCA" in ch:
                state["rel"] = ch["commRsClientCertCA"]["attributes"]
        return 200, {}

    def user_post(req):
        body = json.loads(req.content.decode() or "{}")
        state["user"] = body["aaaUserCert"]["attributes"]["data"]
        return 200, {}

    routes = {("POST", "/api/aaaLogin.json"): (200, {"imdata": [{"aaaLogin": {"attributes": {"token": "t"}}}]}),
              ("GET", "/rsKeyRing.json"): (200, {"imdata": [{"commRsKeyRing": {"attributes": {"tnPkiKeyRingName": "default"}}}]}),
              ("GET", "/https.json"): (lambda req: (200, {"imdata": [{"commHttps": {"attributes": {"clientCertAuthState": state["https"]}}}]} )),
              ("POST", "/https.json"): https_post,
              ("GET", "/tp-"): tp_get,
              ("POST", "/tp-"): tp_post,
              ("DELETE", "/tp-"): (lambda req: (200, state["tp"].pop(_tp_name_from(req), None) or {})),
              ("GET", "/rsclientCertCA.json"): rel_get,
              ("DELETE", "/rsclientCertCA.json"): (lambda req: (200, state.__setitem__("rel", None) or {})),
              ("GET", "/usercert-"): user_get,
              ("POST", "/usercert-"): user_post,
              ("DELETE", "/usercert-"): (lambda req: (200, state.__setitem__("user", None) or {})),
              ("GET", "/keyring-"): (200, {"imdata": [{"pkiKeyRing": {"attributes": {"cert": b.cert_pem.decode(), "certValidUntil": "2027", "descr": "ACR managed"}}}]})}
    ad, rec = mk("cisco-aci", routes)
    monkeypatch.setattr(ad, "_wait_https", lambda timeout=90: {"sha256": "x", "serial": "1"})

    ad.install(b)
    prev = ad.bind(b.name, {"type": "ca-trust", "name": "acr-lab-trust"})
    assert json.loads(prev)["existed"] is False
    assert ad.bound_ok(b, {"type": "ca-trust", "name": "acr-lab-trust"})
    # rotate: new chain on the same named TP
    ad.install(b2)
    prev2 = ad.bind(b2.name, {"type": "ca-trust", "name": "acr-lab-trust"})
    assert json.loads(prev2)["existed"] is True and json.loads(prev2)["certChain"]
    assert ad.bound_ok(b2, {"type": "ca-trust", "name": "acr-lab-trust"})
    ad.rollback(prev2, {"type": "ca-trust", "name": "acr-lab-trust"})
    assert ad.bound_ok(b, {"type": "ca-trust", "name": "acr-lab-trust"})
    ad.rollback(prev, {"type": "ca-trust", "name": "acr-lab-trust"})
    assert not ad.bound_ok(b, {"type": "ca-trust", "name": "acr-lab-trust"})

    ad.install(b)
    caprev = ad.bind(b.name, {"type": "cert-auth-ca", "name": "acr-lab-trust"})
    assert ad.bound_ok(b, {"type": "cert-auth-ca", "name": "acr-lab-trust"})
    ad.rollback(caprev, {"type": "cert-auth-ca", "name": "acr-lab-trust"})
    assert not ad.bound_ok(b, {"type": "cert-auth-ca", "name": "acr-lab-trust"})

    with pytest.raises(Exception, match="self-signed"):
        ad.bind(b.name, {"type": "user-cert", "user": "acr-certauth", "cert_name": "acr-admin-cert"})
    ss = _selfsigned_bundle()
    ad.install(ss)
    urev = ad.bind(ss.name, {"type": "user-cert", "user": "acr-certauth", "cert_name": "acr-admin-cert"})
    assert ad.bound_ok(ss, {"type": "user-cert", "user": "acr-certauth", "cert_name": "acr-admin-cert"})
    ad.rollback(urev, {"type": "user-cert", "user": "acr-certauth", "cert_name": "acr-admin-cert"})
    assert not ad.bound_ok(ss, {"type": "user-cert", "user": "acr-certauth", "cert_name": "acr-admin-cert"})


def test_cisco_aci_prunes_unused_keyrings_at_the_eight_ring_limit(monkeypatch):
    b = _bundle("rsa2048")
    rings = [{"name": "default", "descr": "factory"},
             {"name": "acr-old-1", "descr": "ACR managed"},
             {"name": "acr-old-2", "descr": "ACR managed"},
             {"name": "acr-old-3", "descr": "ACR managed"},
             {"name": "acr-old-4", "descr": "ACR managed"},
             {"name": "acr-old-5", "descr": "ACR managed"},
             {"name": "manual", "descr": "manual"},
             {"name": "current", "descr": "ACR managed"}]
    deleted = []

    def all_kr(_self=None):
        return list(rings)

    routes = {("POST", "/api/aaaLogin.json"): (200, {"imdata": [{"aaaLogin": {"attributes": {"token": "t"}}}]}),
              ("GET", "/rsKeyRing.json"): (200, {"imdata": [{"commRsKeyRing": {"attributes": {"tnPkiKeyRingName": "current"}}}]}),
              ("GET", "/keyring-"): (404, {}),
              ("GET", "/tp-"): (404, {}),
              ("DELETE", "/keyring-"): (lambda req: (200, deleted.append(req.url.path) or {})),
              ("GET", "/pkiKeyRing.json"): (lambda req: (200, {"imdata": [{"pkiKeyRing": {"attributes": r}} for r in rings]}))}
    ad, rec = mk("cisco-aci", routes)
    # intercept list + delete so the in-memory list shrinks
    def _all(self=None):
        return list(rings)
    ad._all_keyrings = _all
    def _remove(name):
        rings[:] = [r for r in rings if r["name"] != name]
        deleted.append(name)
    ad.remove = _remove
    ad.install(b)
    assert "acr-old-1" in deleted
    assert all(n not in deleted for n in ("default", "manual", "current"))
    assert any("keyring-"+b.name in p for m, p, *_ in rec.calls if m == "POST")


def test_cisco_aci_requires_self_signed_root_and_accepts_extra_ca_pem():
    """APIC pkiTP rejects a chain that does not end at a self-signed root."""
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    now = dt.datetime.now(dt.timezone.utc)
    def ca(cn, issuer_key=None, issuer_cert=None, key=None):
        key = key or certs.new_key("rsa2048")
        subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        iss_name = issuer_cert.subject if issuer_cert is not None else subj
        iss_key = issuer_key or key
        c = (x509.CertificateBuilder().subject_name(subj).issuer_name(iss_name).public_key(key.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=30))
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
             .sign(iss_key, hashes.SHA256()))
        return key, c
    root_key, root = ca("root.example.test")
    int_key, inter = ca("int.example.test", issuer_key=root_key, issuer_cert=root)
    leaf_key = certs.new_key("rsa2048")
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf.example.test")]))
            .issuer_name(inter.subject).public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(int_key, hashes.SHA256()))
    incomplete = certs.Bundle("acr-le-like", leaf.public_bytes(serialization.Encoding.PEM),
                              inter.public_bytes(serialization.Encoding.PEM), certs.key_pem(leaf_key))
    routes = {("POST", "/api/aaaLogin.json"): (200, {"imdata": [{"aaaLogin": {"attributes": {"token": "t"}}}]}),
              ("GET", "/rsKeyRing.json"): (200, {"imdata": [{"commRsKeyRing": {"attributes": {"tnPkiKeyRingName": "default"}}}]}),
              ("GET", "/keyring-"): (404, {}),
              ("GET", "/tp-"): (404, {}),
              ("GET", "/pkiKeyRing.json"): (200, {"imdata": []}),
              ("GET", "/pkiTP.json"): (200, {"imdata": []})}
    ad, rec = mk("cisco-aci", routes)
    with pytest.raises(Exception, match="self-signed root"):
        ad.install(incomplete)
    assert not any("/tp-" in p for m, p, *_ in rec.calls if m == "POST")
    root_pem = root.public_bytes(serialization.Encoding.PEM).decode()
    ad2, rec2 = mk("cisco-aci", routes, settings={"extra_ca_pem": root_pem})
    ad2.install(incomplete)
    posts = [json.loads(body) for m, p, _, body in rec2.calls if m == "POST" and "/tp-" in p]
    assert posts and "BEGIN" in posts[0]["pkiTP"]["attributes"]["certChain"]
    # both intermediate and root must be in the trustpoint
    chain = posts[0]["pkiTP"]["attributes"]["certChain"]
    assert chain.count("BEGIN CERTIFICATE") == 2
