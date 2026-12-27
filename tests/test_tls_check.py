import asyncio
import datetime as dt
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.pipeline import tls_check
from app.pipeline.tls_check import analyze_cert, check_tls

UTC = dt.timezone.utc
NOW = dt.datetime.now(UTC)


def _name(cn: str, org: str | None = None) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        attrs.insert(0, x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    return x509.Name(attrs)


def make_cert(cn, sans, issuer_cert=None, issuer_key=None, *, start=None, end=None, ca=False):
    key = ec.generate_private_key(ec.SECP256R1())
    start = start or NOW - dt.timedelta(days=30)
    end = end or NOW + dt.timedelta(days=60)
    subject = _name(cn, "Test CA" if ca else None)
    issuer_name = issuer_cert.subject if issuer_cert else subject  # no issuer means self-signed
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    cert = b.sign(issuer_key or key, hashes.SHA256())
    return cert, key


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


@pytest.fixture
def ca():
    return make_cert("Test Root", None, ca=True)


async def serve(tmp_path, cert, key, chain=()):
    cf, kf = tmp_path / "c.pem", tmp_path / "k.pem"
    cf.write_bytes(pem(cert) + b"".join(pem(c) for c in chain))
    kf.write_bytes(key_pem(key))
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cf, kf)

    async def handler(r, w):
        w.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=sctx)
    return server, server.sockets[0].getsockname()[1]


def client_ctx(ca_cert=None):
    ctx = ssl.create_default_context()
    if ca_cert is not None:
        ctx.load_verify_locations(cadata=pem(ca_cert).decode())
    return ctx


@pytest.fixture(autouse=True)
def local_resolution(monkeypatch):
    async def fake(host, port):
        return "127.0.0.1"

    monkeypatch.setattr(tls_check, "resolve_public", fake)


async def run(tmp_path, cert, key, host, ctx, chain=()):
    server, port = await serve(tmp_path, cert, key, chain)
    try:
        return await check_tls(host, port, ssl_context=ctx)
    finally:
        server.close()
        await server.wait_closed()


async def test_valid_certificate(tmp_path, ca):
    ca_cert, ca_key = ca
    leaf, key = make_cert("shop.example", ["shop.example"], ca_cert, ca_key)
    ev = await run(tmp_path, leaf, key, "shop.example", client_ctx(ca_cert))
    assert ev.ok and ev.signals == []
    assert ev.data["issuer"] == "Test CA" and ev.data["names"] == ["shop.example"]
    assert 50 <= ev.data["days_left"] <= 60 and ev.data["protocol"].startswith("TLS")


async def test_brand_new_certificate_is_low_signal(tmp_path, ca):
    ca_cert, ca_key = ca
    leaf, key = make_cert("shop.example", ["shop.example"], ca_cert, ca_key, start=NOW - dt.timedelta(hours=5))
    ev = await run(tmp_path, leaf, key, "shop.example", client_ctx(ca_cert))
    assert [(s.code, s.severity) for s in ev.signals] == [("tls_cert_brand_new", "low")]


async def test_hostname_mismatch_is_high(tmp_path, ca):
    ca_cert, ca_key = ca
    leaf, key = make_cert("other.example", ["other.example"], ca_cert, ca_key)
    ev = await run(tmp_path, leaf, key, "paypa1.example", client_ctx(ca_cert))
    assert [(s.code, s.severity) for s in ev.signals] == [("tls_name_mismatch", "high")]


async def test_self_signed_is_high(tmp_path):
    leaf, key = make_cert("shop.example", ["shop.example"])
    ev = await run(tmp_path, leaf, key, "shop.example", client_ctx())
    assert [s.code for s in ev.signals] == ["tls_self_signed"]
    assert ev.ok


async def test_expired_certificate(tmp_path, ca):
    ca_cert, ca_key = ca
    leaf, key = make_cert("shop.example", ["shop.example"], ca_cert, ca_key,
                          start=NOW - dt.timedelta(days=100), end=NOW - dt.timedelta(days=10))
    ev = await run(tmp_path, leaf, key, "shop.example", client_ctx(ca_cert))
    assert [s.code for s in ev.signals] == ["tls_expired"]


async def test_untrusted_issuer(tmp_path, ca):
    ca_cert, ca_key = ca
    leaf, key = make_cert("shop.example", ["shop.example"], ca_cert, ca_key)
    ev = await run(tmp_path, leaf, key, "shop.example", client_ctx())  # CA not trusted by client
    assert [s.code for s in ev.signals] == ["tls_untrusted"]


async def test_connection_refused_is_unknown_not_suspicious():
    ev = await check_tls("shop.example", 1)  # nothing listens on port 1
    assert ev.ok is False and ev.signals == [] and ev.error


async def test_ip_literal_is_skipped():
    ev = await check_tls("93.184.216.34")
    assert ev.ok is False and ev.error == "not_a_domain"


async def test_private_resolution_is_blocked(monkeypatch):
    from app.net.safe_http import BlockedTargetError

    async def blocked(host, port):
        raise BlockedTargetError("x")

    monkeypatch.setattr(tls_check, "resolve_public", blocked)
    ev = await check_tls("internal.example")
    assert ev.ok is False and [s.code for s in ev.signals] == ["private_target"]


async def test_timeout_is_unknown(monkeypatch):
    async def hang(*a, **k):
        await asyncio.sleep(5)

    monkeypatch.setattr(tls_check.asyncio, "open_connection", hang)
    monkeypatch.setattr(tls_check, "CONNECT_TIMEOUT_S", 0.05)
    ev = await check_tls("slow.example")
    assert ev.ok is False and ev.signals == []


def test_analyze_cert_pure():
    cert = {
        "subject": ((("commonName", "a.example"),),),
        "issuer": ((("organizationName", "Let's Encrypt"),), (("commonName", "R11"),)),
        "notBefore": "Dec 20 00:00:00 2026 GMT",
        "notAfter": "Mar 20 00:00:00 2027 GMT",
        "subjectAltName": (("DNS", "a.example"), ("DNS", "www.a.example"), ("IP Address", "1.2.3.4")),
    }
    data, sigs = analyze_cert(cert, dt.datetime(2026, 12, 26, tzinfo=UTC))
    assert data["issuer"] == "Let's Encrypt" and data["names"] == ["a.example", "www.a.example"]
    assert data["cert_age_days"] == 6 and [s.code for s in sigs] == ["tls_cert_brand_new"]


def _verr(message: str) -> ssl.SSLCertVerificationError:
    e = ssl.SSLCertVerificationError(1, message)
    e.verify_message = message
    return e


@pytest.mark.parametrize(
    "message,code",
    [
        ("self-signed certificate", "tls_self_signed"),
        ("self-signed certificate in certificate chain", "tls_untrusted"),
        ("Hostname mismatch, certificate is not valid for 'x'.", "tls_name_mismatch"),
        ("certificate has expired", "tls_expired"),
        ("unable to get local issuer certificate", "tls_untrusted"),
        ("something unexpected", "tls_untrusted"),
    ],
)
def test_verify_error_classification(message, code):
    assert tls_check.classify_verify_error(_verr(message)).code == code


async def test_dns_failure_is_unknown_not_a_crash(monkeypatch):
    import httpcore

    async def nxdomain(host, port):
        raise httpcore.ConnectError("dns lookup failed")

    monkeypatch.setattr(tls_check, "resolve_public", nxdomain)
    ev = await check_tls("no-such.example")
    assert ev.ok is False and ev.signals == [] and ev.error == "ConnectError"
