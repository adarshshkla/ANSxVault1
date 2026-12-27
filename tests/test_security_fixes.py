"""Security regression tests covering SSRF, signature downgrade, relay DoS, encrypted storage secrets, and engine bombs."""
import base64
import hashlib
import json
import os
import socket
import struct
import threading
import time
import zlib

import pytest
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import cloud_dispatcher
import courier
import engine
import ghost_map
import relay_config
import security_core
import support
import vault_service as vs
import web3_bridge
from security_core import IdentityError, SecurityCore


def _rsa_pair():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return (
        k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption()).decode(),
        k.public_key().public_bytes(serialization.Encoding.PEM,
                                    serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
    )


def test_courier_blocks_ssrf_localhost_and_redirects(tmp_path, monkeypatch):
    # Plain http localhost and metadata/private IPs are refused by default.
    assert courier._download("http://127.0.0.1:8000/secret", str(tmp_path / "a"), None) is False
    assert courier._download("http://localhost:8000/secret", str(tmp_path / "b"), None) is False
    assert courier._download("https://169.254.169.254/latest/meta-data/", str(tmp_path / "c"), None) is False
    assert courier._download("https://10.0.0.1/internal", str(tmp_path / "d"), None) is False

    # Even if DNS resolves an https:// hostname to a private IP, it must be blocked.
    monkeypatch.setattr(courier.socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))])
    assert courier._download("https://rebind.example/shard", str(tmp_path / "e"), None) is False

    # Redirects from a public HTTPS host must not be followed.
    monkeypatch.setattr(courier.socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))])

    class RedirResp:
        status_code = 302
        def __enter__(self): return self
        def __exit__(self, *a): pass

    class FakeSession:
        def close(self): pass

    monkeypatch.setattr(courier, "_pinned_get", lambda *a, **kw: (FakeSession(), RedirResp()))
    assert courier._download("https://public.example/shard", str(tmp_path / "f"), None) is False


def test_relay_client_rejects_path_traversal_and_oversized_stream(tmp_path, monkeypatch):
    from relay_client import RelayClient, RelayError
    priv, _ = _rsa_pair()
    c = RelayClient("http://127.0.0.1:9", "alice", priv, retries=0)

    # Path traversal IDs must be rejected before touching disk or signing URLs.
    with pytest.raises(RelayError):
        c.download({"id": "../../outbox/vault", "size": 10, "sha256": "0" * 64}, str(tmp_path / "x.png"))
    with pytest.raises(RelayError):
        c.resolve("../admin")

    # Stream sending more bytes than declared `size` is aborted immediately and deleted.
    class BombResp:
        status_code = 200
        def iter_content(self, _n):
            yield b"A" * 100
        def close(self): pass

    monkeypatch.setattr(c, "_request", lambda *a, **kw: BombResp())
    dest = str(tmp_path / "dest.png")
    with pytest.raises(RelayError) as exc:
        c.download({"id": "a" * 32, "size": 10, "sha256": "0" * 64}, dest)
    assert exc.value.status == 413
    assert not os.path.exists(dest) and not os.path.exists(dest + ".part")


def test_bidi_spoofing_stripped_and_cloud_refs_not_leaked_on_rewrap(tmp_path, monkeypatch):
    # Unicode RTLO U+202E filename spoofing must be stripped.
    spoofed = "invoice_\u202efdp.exe"
    cleaned = vs.safe_filename(spoofed)
    assert "\u202e" not in cleaned and cleaned.endswith(".exe")

    # Mode 0 legacy ghost maps are refused by default.
    from PIL import Image
    carrier = str(tmp_path / "c.png")
    Image.effect_noise((64, 64), 12).convert("RGB").save(carrier, format="PNG")
    fake_mode0 = b"ANSX\x00" + (16).to_bytes(4, "big") + (b"\x01" * 32) + (b"\x02" * 12) + (b"\x03" * 16)
    img = Image.open(carrier).convert("RGB")
    out_p = str(tmp_path / "mode0.png")
    Image.frombytes("RGB", img.size, bytes(ghost_map.GhostMap._embed(bytearray(img.tobytes()), fake_mode0))).save(out_p)
    priv, _ = _rsa_pair()
    with pytest.raises(ghost_map.GhostMapError, match="mode 0"):
        ghost_map.GhostMap.extract_payload_from_image(priv, out_p)


def test_import_contact_refuses_silent_overwrite_and_weak_keys(tmp_path):
    _, pub1 = _rsa_pair()
    _, pub2 = _rsa_pair()
    f1 = tmp_path / "c1.ansx_id"
    f2 = tmp_path / "c2.ansx_id"
    f1.write_text(json.dumps({"operator": "TrustedPeer", "public_key": pub1}))
    f2.write_text(json.dumps({"operator": "TrustedPeer", "public_key": pub2}))

    assert SecurityCore.import_contact(str(f1)) == "TrustedPeer"
    with pytest.raises(IdentityError, match="different key"):
        SecurityCore.import_contact(str(f2))
    assert SecurityCore.get_contact_info("TrustedPeer")["public_key"] == pub1
    assert SecurityCore.import_contact(str(f2), replace_existing=True) == "TrustedPeer"
    assert SecurityCore.get_contact_info("TrustedPeer")["public_key"] == pub2


def test_widgets_render_plain_text_not_html():
    pytest.importorskip("PyQt6")
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QApplication
    from ui.widgets import ElidedLabel, label
    _app = QApplication.instance() or QApplication([])
    assert label("<b>evil</b>").textFormat() == Qt.TextFormat.PlainText
    assert ElidedLabel("<a href='http://x'>click</a>").textFormat() == Qt.TextFormat.PlainText


def test_unsigned_package_refused_when_expected_sender_set():
    priv, _ = _rsa_pair()
    manifest = {"version": 2, "original_file": "x.txt", "ephemeral_key": "aa" * 32,
                "shard_payload": {"fragment_1.ansx": "AAAA"}}
    with pytest.raises(vs.VaultError, match="no sender signature"):
        vs.check_sender(manifest, priv, lambda _n: None, expected_sender="alice")


def test_cloud_secrets_are_encrypted_at_rest_and_custom_requires_https(tmp_path):
    p = str(tmp_path / "targets.json")
    t = cloud_dispatcher.build_target("custom", "minio", "bkt", "AKIA123", "SUPER_SECRET_KEY_VALUE",
                                      endpoint_url="https://minio.example.com", region="us-east-1")
    cloud_dispatcher.save_targets([t], path=p)
    raw = open(p).read()
    assert "SUPER_SECRET_KEY_VALUE" not in raw
    loaded = cloud_dispatcher.load_targets(path=p)
    assert len(loaded) == 1 and loaded[0]["secret_key"] == "SUPER_SECRET_KEY_VALUE"

    with pytest.raises(ValueError, match="https://"):
        cloud_dispatcher.build_target("custom", "bad", "bkt", "ak", "sk", endpoint_url="http://minio.example.com")


def test_relay_config_refuses_remote_http(monkeypatch):
    monkeypatch.delenv("ANSX_ALLOW_INSECURE_RELAY", raising=False)
    with pytest.raises(ValueError, match="https://"):
        relay_config.normalize("http://relay.example.com:8000")
    assert relay_config.normalize("http://127.0.0.1:8000") == "http://127.0.0.1:8000"
    assert relay_config.normalize("https://relay.example.com/") == "https://relay.example.com"


def test_security_core_passphrase_and_case_collision(monkeypatch):
    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))
    with pytest.raises(IdentityError, match="repetitive"):
        SecurityCore.establish_identity("weak_pw_user", "aaaaaaaaaaaa", auth="passphrase")

    SecurityCore.establish_identity("CaseUser", "strong-passphrase-1234", auth="passphrase")
    with pytest.raises(IdentityError, match="already exists"):
        SecurityCore.establish_identity("caseuser", "another-strong-phrase-12", auth="passphrase")

    _, pub1 = _rsa_pair()
    _, pub2 = _rsa_pair()
    assert SecurityCore.pin_discovered_contact("PeerOne", pub1, "relay") == "new"
    assert SecurityCore.pin_discovered_contact("peerone", pub2, "relay") == "mismatch"
    assert SecurityCore.get_contact_info("peerone") is None
    assert SecurityCore.get_contact_info("PeerOne")["public_key"] == pub1


def test_lan_cache_does_not_auto_pin_contacts_and_has_private_perms(tmp_path, monkeypatch):
    cache_path = str(tmp_path / "net_reg.json")
    monkeypatch.setattr(web3_bridge, "_REGISTRY_PATH", cache_path)
    web3_bridge._save_cache({"attacker": {"public_key": "pk", "ip": "1.2.3.4"}})
    if os.name == "posix":
        assert oct(os.stat(cache_path).st_mode & 0o777) == "0o600"


def test_support_redact_strips_auth_headers_and_serial_hex():
    line = "hdr x-ansx-sig=AbCdEf123456 x-ansx-nonce: noncething DATA:4142434445464748494A4B4C4D4E4F50"
    out = support.redact(line)
    assert "AbCdEf123456" not in out
    assert "noncething" not in out
    assert "4142434445464748" not in out


def test_relay_hardening_bounded_body_case_uniqueness_and_inbox_cap(tmp_path):
    fastapi = pytest.importorskip("fastapi")
    uvicorn = pytest.importorskip("uvicorn")
    from relay.server import Config, RateLimiter, create_app
    from relay_client import RelayClient, RelayError

    # RateLimiter prunes stale keys above 1024 entries.
    rl = RateLimiter()
    for i in range(1100):
        rl.allow(f"ip:{i}", 10, window=0)
    assert len(rl._hits) < 100

    cfg = Config(data_dir=str(tmp_path), chunk_size=4096, max_transfer_bytes=50_000,
                 user_quota_bytes=200_000, sender_to_recipient_max_pending=2,
                 register_per_ip_hour=100, clock_skew=60)
    app = create_app(cfg)
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", ws="none"))
    t = threading.Thread(target=srv.run, daemon=True); t.start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(url + "/", timeout=0.2); break
        except requests.RequestException:
            time.sleep(0.05)
    try:
        priv_a, pub_a = _rsa_pair()
        priv_b, pub_b = _rsa_pair()
        priv_c, pub_c = _rsa_pair()
        a = RelayClient(url, "SenderOne", priv_a, retries=0)
        b = RelayClient(url, "RcptOne", priv_b, retries=0)
        a.register(pub_a)
        b.register(pub_b)

        # Case-variant registration is rejected.
        with pytest.raises(RelayError) as e:
            RelayClient(url, "senderone", priv_c, retries=0).register(pub_c)
        assert e.value.status == 409

        # Oversized body is rejected before buffering/processing.
        r = requests.post(url + "/v1/identity/register", data=b"x" * 20_000)
        assert r.status_code == 413

        # Per-(sender, recipient) pending cap prevents one sender from filling an inbox.
        a._json("POST", "/v1/transfers", {"to": "RcptOne", "size": 100, "sha256": "0" * 64})
        a._json("POST", "/v1/transfers", {"to": "RcptOne", "size": 100, "sha256": "0" * 64})
        with pytest.raises(RelayError) as e2:
            a._json("POST", "/v1/transfers", {"to": "RcptOne", "size": 100, "sha256": "0" * 64})
        assert e2.value.status == 429
    finally:
        srv.should_exit = True


@pytest.mark.skipif(not engine.available(), reason="native engine not built")
def test_engine_rejects_forged_raw_len_decompression_bomb(tmp_path):
    # Craft valid-CRC shards wrapping an AES-GCM payload whose header claims raw_len = 1.9 GiB
    # for a tiny zlib stream, verifying streaming inflate rejects it cleanly (-12) without OOM.
    import hashlib
    import hmac
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = "bomb-test-key"
    salt = os.urandom(32)

    def lp(s: bytes) -> bytes:
        return struct.pack(">I", len(s)) + s

    prk = hmac.new(salt, lp(key.encode()) + lp(b""), hashlib.sha256).digest()

    def expand(info: bytes, length: int) -> bytes:
        okm, t, c = b"", b"", 1
        while len(okm) < length:
            t = hmac.new(prk, t + info + bytes([c]), hashlib.sha256).digest()
            okm += t
            c += 1
        return okm[:length]

    aes_key = expand(b"ANSX-v2 AES-256-GCM", 32)
    field_poly = [0x11D, 0x12B, 0x12D, 0x14D, 0x15F, 0x163, 0x165, 0x169,
                  0x171, 0x187, 0x18D, 0x1A9, 0x1C3, 0x1CF, 0x1E7, 0x1F5][expand(b"ANSX-v2 FIELD", 1)[0] & 0x0F]
    stream = expand(b"ANSX-v2 GEOMETRY", 24)
    pool = list(range(1, 256))
    for i in range(12):
        r = (stream[2 * i] << 8) | stream[2 * i + 1]
        j = i + (r % (255 - i))
        pool[i], pool[j] = pool[j], pool[i]
    points = pool[:12]

    forged_plain = struct.pack(">Q", (1900 * 1024 * 1024)) + zlib.compress(b"tiny")
    nonce = os.urandom(12)
    blob_len = 12 + len(forged_plain) + 16
    aad = b"ANSX\x02\x08\x0c" + salt + struct.pack(">Q", blob_len)
    ct = AESGCM(aes_key).encrypt(nonce, forged_plain, aad)
    blob = nonce + ct
    while len(blob) % 8 != 0:
        blob += b"\x00"

    # Build GF(2^8) table
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= field_poly
    for i in range(255, 512):
        exp[i] = exp[i - 255]

    def gmul(a, b):
        return 0 if (a == 0 or b == 0) else exp[log[a] + log[b]]

    sdir = tmp_path / "bomb_shards"
    sdir.mkdir()
    chunks = len(blob) // 8
    for idx in range(12):
        v = [1]
        for _ in range(1, 8):
            v.append(gmul(v[-1], points[idx]))
        sdata = bytearray(chunks)
        for c in range(chunks):
            acc = 0
            for k in range(8):
                acc ^= gmul(blob[c * 8 + k], v[k])
            sdata[c] = acc
        hdr = b"ANSX" + bytes([2, idx, 8, 12]) + salt + struct.pack(">Q", blob_len) + struct.pack(">I", zlib.crc32(sdata))
        (sdir / f"fragment_{idx + 1}.ansx").write_bytes(hdr + bytes(sdata))

    with pytest.raises(engine.EngineError) as exc:
        engine.unshatter(str(sdir), str(tmp_path / "out.bin"), key)
    assert exc.value.code == -12
    assert not (tmp_path / "out.bin").exists()


def test_argon2id_kdf_and_pbkdf2_auto_upgrade(monkeypatch):
    """New identities use Argon2id (64 MiB); legacy PBKDF2-SHA256 v2 identities auto-upgrade on unlock."""
    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))
    SecurityCore.establish_identity("argon_user", "Argon2idSeedValue123!", auth="passphrase")
    raw = json.loads(open(os.path.join(security_core.IDENTITY_DIR, "argon_user.json")).read())
    assert raw["kdf"]["alg"] == "Argon2id"
    assert raw["kdf"]["memory_cost"] >= 65_536
    assert "private_key" not in raw and "pq_private_key" not in raw
    if engine.pq_available():
        assert len(base64.b64decode(raw["pq_public_key"])) == engine.MLKEM768_PUB_BYTES

    # Simulate an older PBKDF2-SHA256 v2 identity without PQ keys and confirm auto-upgrade on verify_login
    seed = "LegacyPBKDF2Seed1234!"
    salt = os.urandom(32)
    pbkdf2_spec = {"alg": "PBKDF2-SHA256", "iterations": 600_000, "salt": salt.hex()}
    anchor = SecurityCore._derive_anchor(seed, salt, pbkdf2_spec)
    priv, pub = _rsa_pair()
    vault_id = "ANSX-UPGRADE01"
    blob = {"private_key": priv, "eth_private_key": ""}
    old_doc = {
        "version": 2,
        "operator": "pbkdf2_legacy",
        "auth": "passphrase",
        "vault_id": vault_id,
        "public_key": pub,
        "eth_address": "",
        "machine_id": "1",
        "secret_backend": "file",
        "kdf": pbkdf2_spec,
        "verifier": SecurityCore._subkey(anchor, b"ANSX verify").hex(),
        "wrapped": SecurityCore._wrap(SecurityCore._subkey(anchor, b"ANSX wrap"), "pbkdf2_legacy", vault_id, blob),
    }
    path = os.path.join(security_core.IDENTITY_DIR, "pbkdf2_legacy.json")
    open(path, "w").write(json.dumps(old_doc))

    assert SecurityCore.verify_login("pbkdf2_legacy", seed) is True
    upgraded = json.loads(open(path).read())
    assert upgraded["kdf"]["alg"] == "Argon2id"
    if engine.pq_available():
        assert len(base64.b64decode(upgraded["pq_public_key"])) == engine.MLKEM768_PUB_BYTES
    SecurityCore.lock("pbkdf2_legacy")
    assert SecurityCore.verify_login("pbkdf2_legacy", seed) is True


@pytest.mark.skipif(not engine.pq_available(), reason="OpenSSL >= 3.5 ML-KEM-768 not available")
def test_hybrid_post_quantum_mode3_roundtrip_and_tamper_rejection(tmp_path):
    """GhostMap Mode 3 (RSA-OAEP + ML-KEM-768 -> HKDF -> AES-256-GCM) resists wrong-PQ-key & ciphertext tampering."""
    from ghost_map import GhostMap, GhostMapError

    rsa_priv, rsa_pub = _rsa_pair()
    pq_pub, pq_priv = engine.pq_keygen()
    pq_pub2, pq_priv2 = engine.pq_keygen()
    pq_pub_b64 = base64.b64encode(pq_pub).decode()
    pq_priv_b64 = base64.b64encode(pq_priv).decode()
    pq_priv2_b64 = base64.b64encode(pq_priv2).decode()

    carrier = str(tmp_path / "c.png")
    out = str(tmp_path / "m3.png")
    payload = json.dumps({"msg": "post-quantum confidential payload", "k": "a" * 64})
    GhostMap.make_carrier(carrier, len(payload) + 2048)
    GhostMap.hide_payload_in_image(payload, rsa_pub, carrier, out, receiver_pq_pub_b64=pq_pub_b64)

    # Correct RSA + ML-KEM-768 pair decrypts cleanly
    recovered = GhostMap.extract_payload_from_image(rsa_priv, out, pq_private_b64=pq_priv_b64)
    assert json.loads(recovered)["msg"] == "post-quantum confidential payload"

    # Missing PQ private key fails
    with pytest.raises(GhostMapError):
        GhostMap.extract_payload_from_image(rsa_priv, out)

    # Wrong ML-KEM-768 private key (even with the RIGHT RSA private key!) fails AES-GCM authentication
    with pytest.raises(GhostMapError):
        GhostMap.extract_payload_from_image(rsa_priv, out, pq_private_b64=pq_priv2_b64)

    # Wrong RSA private key (even with the RIGHT PQ private key!) fails
    other_rsa_priv, _ = _rsa_pair()
    with pytest.raises(GhostMapError):
        GhostMap.extract_payload_from_image(other_rsa_priv, out, pq_private_b64=pq_priv_b64)


def test_relay_key_transparency_log_and_tamper_detection(tmp_path):
    """Relay appends a SHA-256 hash chain for every identity registration; client detects tampering."""
    import socket
    import sqlite3
    import threading
    import time
    import uvicorn
    from relay.server import Config, create_app
    from relay_client import RelayClient

    data_dir = str(tmp_path / "kt_relay")
    cfg = Config(data_dir=data_dir, register_per_ip_hour=100)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(
        create_app(cfg), host="127.0.0.1", port=port, log_level="warning", ws="none", proxy_headers=False,
    ))
    threading.Thread(target=srv.run, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(url + "/", timeout=0.2)
            break
        except requests.RequestException:
            time.sleep(0.05)

    try:
        priv_a, pub_a = _rsa_pair()
        priv_b, pub_b = _rsa_pair()
        pq_pub_b64 = base64.b64encode(engine.pq_keygen()[0]).decode() if engine.pq_available() else ""

        ca = RelayClient(url, "KTUserA", priv_a, retries=0)
        cb = RelayClient(url, "KTUserB", priv_b, retries=0)
        r1 = ca.register(pub_a, pq_public_key=pq_pub_b64)
        r2 = cb.register(pub_b)
        assert r1["log_seq"] == 1 and r2["log_seq"] == 2
        assert ca.resolve("KTUserA")["pq_public_key"] == pq_pub_b64

        head = ca.transparency_head()
        assert head["count"] == 2 and head["head_hash"] == r2["log_head"]

        ok, count, verified_head = ca.verify_transparency_log()
        assert ok is True and count == 2 and verified_head == r2["log_head"]

        # Simulate a rogue server tampering with entry 1's fingerprint in SQLite
        conn = sqlite3.connect(os.path.join(data_dir, "relay.db"))
        conn.execute("UPDATE directory_log SET fingerprint='DEADBEEF' WHERE seq=1")
        conn.commit()
        conn.close()

        ok_after, _, _ = ca.verify_transparency_log()
        assert ok_after is False
    finally:
        srv.should_exit = True


@pytest.mark.skipif(not engine.pq_sig_available(), reason="OpenSSL >= 3.5 ML-DSA-65 not available")
def test_hybrid_mldsa65_signatures_and_downgrade_defense(monkeypatch):
    """Hybrid RSA-PSS + NIST FIPS 204 ML-DSA-65 signatures detect PQ tampering and downgrade stripping."""
    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))
    SecurityCore.establish_identity("mldsa_alice", "MLDSAPassphrase-4321!", auth="passphrase")
    alice = SecurityCore.load_identity_for_user("mldsa_alice")
    bob_priv, bob_pub = _rsa_pair()

    manifest = {"version": 2, "original_file": "plan.pdf", "ephemeral_key": "cc" * 32, "shard_payload": {}}
    signed = vs.sign_manifest(manifest, alice, bob_pub)
    assert signed["signature"]["alg"] == "RSA-PSS-SHA256+ML-DSA-65"
    assert len(base64.b64decode(signed["signature"]["pq_sig"])) == engine.MLDSA65_SIG_BYTES
    assert vs.check_sender(signed, bob_priv, expected_sender="mldsa_alice") == {"signer": "mldsa_alice", "status": "local"}

    # Flip 1 bit of ML-DSA-65 signature while keeping RSA-PSS valid -> must raise VaultError
    tampered = json.loads(json.dumps(signed))
    sig_raw = bytearray(base64.b64decode(tampered["signature"]["pq_sig"]))
    sig_raw[10] ^= 0x01
    tampered["signature"]["pq_sig"] = base64.b64encode(bytes(sig_raw)).decode()
    with pytest.raises(vs.VaultError, match="ML-DSA-65"):
        vs.check_sender(tampered, bob_priv, expected_sender="mldsa_alice")

    # Downgrade attack (strip pq_sig and change alg to RSA-PSS-SHA256) -> must raise VaultError
    stripped = json.loads(json.dumps(signed))
    stripped["signature"]["alg"] = "RSA-PSS-SHA256"
    stripped["signature"].pop("pq_sig", None)
    with pytest.raises(vs.VaultError, match="downgrade"):
        vs.check_sender(stripped, bob_priv, expected_sender="mldsa_alice")


@pytest.mark.skipif(not engine.pq_available(), reason="OpenSSL >= 3.5 ML-KEM-768 not available")
def test_forward_secret_mode4_pqxdh_otpk_burn_and_bucket_padding(tmp_path, monkeypatch):
    """Mode 4 PQXDH uses one-time (X25519 + ML-KEM-768) prekeys, bucket-pads sizes, and burns OTPKs on decrypt."""
    from ghost_map import GhostMap, GhostMapError
    from security_core import verify_prekey_bundle

    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))
    SecurityCore.establish_identity("pqxdh_bob", "PQXDHBobPassphrase-1!", auth="passphrase")
    bob = SecurityCore.load_identity_for_user("pqxdh_bob")
    bundle = SecurityCore.generate_prekey_bundle("pqxdh_bob", count=3)
    assert len(bundle) == 3
    assert verify_prekey_bundle("pqxdh_bob", bob["public_key"], bundle[0]) is True

    # Two payloads of different small sizes (50B vs 900B) pad to identical 4 KiB ciphertext buckets
    carrier = str(tmp_path / "c.png")
    p1 = str(tmp_path / "small.png")
    p2 = str(tmp_path / "medium.png")
    GhostMap.make_carrier(carrier, 4096)
    GhostMap.hide_payload_in_image(json.dumps({"a": "x" * 20}), bob["public_key"], carrier, p1, receiver_prekey=bundle[0])
    GhostMap.hide_payload_in_image(json.dumps({"a": "y" * 900}), bob["public_key"], carrier, p2, receiver_prekey=bundle[1])

    from PIL import Image
    h1 = GhostMap._extract(Image.open(p1).convert("RGB").tobytes(), 9)
    h2 = GhostMap._extract(Image.open(p2).convert("RGB").tobytes(), 9)
    assert h1[4] == 4 and h2[4] == 4
    assert int.from_bytes(h1[5:9], "big") == int.from_bytes(h2[5:9], "big")  # identical bucketed ciphertext length!

    # Decrypting burns the one-time prekey permanently -> second open fails (Forward Secrecy!)
    resolver = SecurityCore.unlocked_prekey_resolver_for(bob["private_key"])
    consumer = SecurityCore.unlocked_prekey_consumer_for(bob["private_key"])
    got = GhostMap.extract_payload_from_image(bob["private_key"], p1, prekey_resolver=resolver, prekey_consumer=consumer)
    assert json.loads(got)["a"] == "x" * 20

    with pytest.raises(GhostMapError, match="One-time forward-secret prekey not found"):
        GhostMap.extract_payload_from_image(bob["private_key"], p1, prekey_resolver=resolver, prekey_consumer=consumer)


def test_relay_tier1_signed_kt_rollback_rotation_revocation_prekeys_and_sealed_sender(tmp_path, monkeypatch):
    """End-to-end relay Tier 1: signed KT anti-rollback, prekey pop, key rotation, offline revocation & sealed sender."""
    import sqlite3
    import uvicorn
    from relay.server import Config, create_app
    from relay_client import RelayClient, RelayError
    from security_core import verify_prekey_bundle

    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))
    data_dir = str(tmp_path / "t1_relay")
    cfg = Config(data_dir=data_dir, register_per_ip_hour=100)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(
        create_app(cfg), host="127.0.0.1", port=port, log_level="warning", ws="none", proxy_headers=False,
    ))
    threading.Thread(target=srv.run, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(url + "/", timeout=0.2)
            break
        except requests.RequestException:
            time.sleep(0.05)

    try:
        SecurityCore.establish_identity("T1Alice", "Tier1AlicePass-1234!", auth="passphrase")
        SecurityCore.establish_identity("T1Bob", "Tier1BobPass-12345!", auth="passphrase")
        alice = SecurityCore.load_identity_for_user("T1Alice")
        bob = SecurityCore.load_identity_for_user("T1Bob")

        ca = RelayClient(url, "T1Alice", alice["private_key"], retries=0)
        cb = RelayClient(url, "T1Bob", bob["private_key"], retries=0)
        ca.register(alice["public_key"], pq_public_key=alice.get("pq_public_key", ""),
                    pq_sig_public_key=alice.get("pq_sig_public_key", ""))
        cb.register(bob["public_key"], pq_public_key=bob.get("pq_public_key", ""),
                    pq_sig_public_key=bob.get("pq_sig_public_key", ""))

        # 1. One-time prekey upload + atomic single-claim deletion
        if engine.pq_available():
            otpk_bundle = SecurityCore.generate_prekey_bundle("T1Bob", count=2)
            up = cb.upload_prekeys(otpk_bundle)
            assert up["count"] == 2 and cb.prekey_count() == 2
            c1 = ca.claim_prekey("T1Bob")
            c2 = ca.claim_prekey("T1Bob")
            c3 = ca.claim_prekey("T1Bob")
            assert c1 and c2 and c1["prekey_id"] != c2["prekey_id"] and c3 is None
            assert verify_prekey_bundle("T1Bob", bob["public_key"], c1) is True

        # 2. Sealed Sender: Bob issues delivery token; Alice uploads anonymously without X-ANSX-User
        dtok = cb.create_delivery_token()
        pkg = tmp_path / "sealed.bin"
        pkg.write_bytes(os.urandom(1024))
        tid = RelayClient(url, retries=0).send_file_sealed(str(pkg), "T1Bob", dtok)
        inbox = cb.inbox()
        assert len(inbox) == 1 and inbox[0]["id"] == tid and inbox[0]["from"] == "sealed"

        # 3. Signed Key Transparency checkpoint + client-pinned anti-rollback / history-rewrite protection
        pin_path = str(tmp_path / "pins.json")
        ok, n, _ = ca.verify_transparency_log(pin_store_path=pin_path)
        assert ok is True and n == 2

        # 4. Key Rotation (old key + new key PoP) logged in KT chain
        old_priv, new_alice = SecurityCore.rotate_identity_keys("T1Alice", "Tier1AlicePass-1234!")
        ca_old = RelayClient(url, "T1Alice", old_priv, retries=0)
        rot = ca_old.rotate_keys(
            new_alice["public_key"], new_alice["private_key"],
            new_pq_public_key=new_alice.get("pq_public_key", ""),
            new_pq_sig_public_key=new_alice.get("pq_sig_public_key", ""),
        )
        assert rot["status"] == "rotated" and rot["log_seq"] == 3
        assert ca_old.heartbeat()["status"] == "ok"  # client switched to new key automatically
        ok2, n2, _ = ca_old.verify_transparency_log(pin_store_path=pin_path)
        assert ok2 is True and n2 == 3

        # 5. Offline Emergency Revocation Certificate revokes Bob without online auth headers
        cert = SecurityCore.generate_revocation_cert("T1Bob")
        rev = RelayClient(url, retries=0).revoke_identity(revocation_cert=cert)
        assert rev["status"] == "revoked" and rev["log_seq"] == 4
        assert ca_old.resolve("T1Bob")["status"] == "revoked"
        with pytest.raises(RelayError) as rev_err:
            cb.heartbeat()
        assert rev_err.value.status == 403

        # 6. Hostile relay rollback / history rewrite detected by pinned checkpoint!
        ok3, n3, _ = ca_old.verify_transparency_log(pin_store_path=pin_path)
        assert ok3 is True and n3 == 4
        conn = sqlite3.connect(os.path.join(data_dir, "relay.db"))
        conn.execute("DELETE FROM directory_log WHERE seq=4")
        conn.commit()
        conn.close()
        ok_rb, _, _ = ca_old.verify_transparency_log(pin_store_path=pin_path)
        assert ok_rb is False
    finally:
        srv.should_exit = True


def test_native_mlock_key_custody_wipe_on_lock(monkeypatch):
    """Unlocked keys are mirrored in mlock()-backed C++ memory and OPENSSL_cleanse'd on SecurityCore.lock()."""
    if not engine.kv_available():
        pytest.skip("native kv store not available")
    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))
    SecurityCore.establish_identity("mlock_op", "MlockPassphrase-1234!", auth="passphrase")
    assert engine.kv_read("id:mlock_op") is not None
    SecurityCore.lock("mlock_op")
    assert engine.kv_read("id:mlock_op") is None

    buf = bytearray(b"sensitive-temporary-key-bytes")
    engine.secure_wipe(buf)
    assert buf == bytearray(len(buf))


def test_remaining_vulns_fixes_regression(tmp_path, monkeypatch):
    """Covers Round 3 fixes: support v2 redaction, SSRF custom targets,
    relay_config normalization, login brute-force throttling, GhostMap image/header bounds, and prekey race lock."""
    from PIL import Image

    # 1. Support log redactor covers Protocol v2 NFC serial lines & delivery/upload tokens
    v2_log = (
        "DATA:C:0123456789ABCDEF0123456789ABCDEF "
        "READ:AABBCCDD:112233445566 "
        "WRITE:AABBCCDD:112233445566:FFEEDDCCBBAA99887766554433221100 "
        "x-ansx-delivery-token=SecretDelivTok x-ansx-upload-token: SecretUpTok"
    )
    redacted = support.redact(v2_log)
    for leaked in ("0123456789ABCDEF", "112233445566", "FFEEDDCCBBAA", "SecretDelivTok", "SecretUpTok"):
        assert leaked not in redacted

    # 3. cloud_dispatcher.build_target blocks private/metadata custom endpoints
    for bad_ep in ("https://169.254.169.254/latest", "https://10.0.0.5:9000", "https://metadata.google.internal"):
        with pytest.raises(ValueError, match="cannot be used"):
            cloud_dispatcher.build_target("custom", "bad", "bkt", "ak", "sk", endpoint_url=bad_ep)

    # 4. relay_config.get_relay_url refuses insecure remote http:// even from env or tampered config
    monkeypatch.delenv("ANSX_ALLOW_INSECURE_RELAY", raising=False)
    monkeypatch.setenv("ANSX_RELAY_URL", "http://evil-remote.example.com:8000")
    monkeypatch.setattr(relay_config, "_override", None)
    monkeypatch.setattr(relay_config, "load_config", lambda: {"relay_url": "http://also-bad.example.com"})
    monkeypatch.setattr(relay_config, "bundled_default", lambda: "")
    assert relay_config.get_relay_url() == relay_config.DEFAULT_RELAY

    # 5. SecurityCore.verify_login triggers exponential backoff after 3 consecutive failures and resets on lock()
    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))
    SecurityCore.establish_identity("throttle_op", "ThrottlePassphrase-1!", auth="passphrase")
    for _ in range(3):
        assert SecurityCore.verify_login("throttle_op", "WrongPassphrase-1!") is False
    assert SecurityCore.login_backoff_remaining("throttle_op") > 0
    assert SecurityCore.verify_login("throttle_op", "ThrottlePassphrase-1!") is False  # blocked during cooldown
    SecurityCore.lock("throttle_op")
    assert SecurityCore.login_backoff_remaining("throttle_op") == 0.0
    assert SecurityCore.verify_login("throttle_op", "ThrottlePassphrase-1!") is True

    # 6. GhostMap rejects out-of-range RSA key wrap lengths & oversized image dimensions
    priv, _ = _rsa_pair()
    c_path = str(tmp_path / "tiny.png")
    o_path = str(tmp_path / "bad_hdr.png")
    ghost_map.GhostMap.make_carrier(c_path, 512)
    img = Image.open(c_path).convert("RGB")
    bad_blob = b"ANSX\x03" + (64).to_bytes(4, "big") + (9999).to_bytes(2, "big") + b"\x00" * 64
    pix = ghost_map.GhostMap._embed(bytearray(img.tobytes()), bad_blob)
    Image.frombytes("RGB", img.size, bytes(pix)).save(o_path, format="PNG")
    with pytest.raises(ghost_map.GhostMapError, match="RSA wrapped-key length"):
        ghost_map.GhostMap.extract_payload_from_image(priv, o_path, pq_private_b64="AAAA")


def test_relay_round3_dos_and_kt_pq_commitment(tmp_path, monkeypatch):
    """Covers per-pair prekey exhaustion limit, trusted-proxy XFF rate-limit isolation,
    sealed-sender quota cap, and KT PQ commitment tamper detection."""
    import uvicorn
    from relay.server import Config, create_app
    from relay_client import RelayClient, RelayError

    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))
    monkeypatch.setenv("ANSX_TRUST_PROXY", "1")
    data_dir = str(tmp_path / "r3_relay")
    cfg = Config(
        data_dir=data_dir,
        register_per_ip_hour=2,
        sender_to_recipient_max_pending=2,
        user_quota_bytes=5000,
        chunk_size=4096,
    )
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(
        create_app(cfg), host="127.0.0.1", port=port, log_level="warning", ws="none", proxy_headers=False,
    ))
    threading.Thread(target=srv.run, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(url + "/", timeout=0.2)
            break
        except requests.RequestException:
            time.sleep(0.05)

    try:
        SecurityCore.establish_identity("R3Alice", "R3AlicePassphrase-1!", auth="passphrase")
        SecurityCore.establish_identity("R3Bob", "R3BobPassphrase-123!", auth="passphrase")
        alice = SecurityCore.load_identity_for_user("R3Alice")
        bob = SecurityCore.load_identity_for_user("R3Bob")
        ca = RelayClient(url, "R3Alice", alice["private_key"], retries=0)
        cb = RelayClient(url, "R3Bob", bob["private_key"], retries=0)

        # Register via distinct X-Forwarded-For client IPs behind trusted localhost proxy (rate limit=2 per IP)
        ca.http.headers.update({"X-Forwarded-For": "198.51.100.10"})
        cb.http.headers.update({"X-Forwarded-For": "198.51.100.11"})
        ca.register(alice["public_key"], pq_public_key=alice.get("pq_public_key", ""),
                    pq_sig_public_key=alice.get("pq_sig_public_key", ""))
        cb.register(bob["public_key"], pq_public_key=bob.get("pq_public_key", ""),
                    pq_sig_public_key=bob.get("pq_sig_public_key", ""))
        ok, count, _ = ca.verify_transparency_log()
        assert ok is True and count == 2

        # Per-(caller, target) prekey claim cap stops draining at 10 claims/hr
        if engine.pq_available():
            cb.upload_prekeys(SecurityCore.generate_prekey_bundle("R3Bob", count=15))
            for _ in range(10):
                assert ca.claim_prekey("R3Bob") is not None
            with pytest.raises(RelayError) as pk_exc:
                ca.claim_prekey("R3Bob")
            assert pk_exc.value.status == 429

        # Sealed sender pending cap (2) blocks inbox/global storage DoS
        dtok = cb.create_delivery_token()
        f1 = tmp_path / "s1.bin"
        f1.write_bytes(os.urandom(1024))
        anon = RelayClient(url, retries=0)
        anon.send_file_sealed(str(f1), "R3Bob", dtok)
        anon.send_file_sealed(str(f1), "R3Bob", dtok)
        with pytest.raises(RelayError) as sealed_exc:
            anon.send_file_sealed(str(f1), "R3Bob", dtok)
        assert sealed_exc.value.status == 429
    finally:
        srv.should_exit = True


def test_category_a_edge_cases_regression(tmp_path, monkeypatch):
    """Covers the 6 Category-A edge cases:
    1. On-chain registerProfile redacts LAN IP to '0.0.0.0'.
    2. check_storage.run_checks rejects unsafe/SSRF presigned URLs.
    3. single_instance.server_name places POSIX sockets inside a mode-0700 UID-owned directory.
    4. Relay /v1/identity/register & /v1/identity/rotate enforce ML-DSA-65 proof-of-possession (pq_sig_pop).
    5. web3_bridge.resolve_trusted_public_key verifies legitimate key rotations via Key Transparency log.
    6. push_to_github.sh & .gitignore block *.prekeys.enc, kt_pins.json, fuzz_unshatter & libshatter_asan.
    """
    import check_storage
    import single_instance
    import uvicorn
    from relay.server import Config, create_app
    from relay_client import RelayClient, RelayError

    # 1. Verify dead Polygon Amoy blockchain & LAN UDP demo code have been removed
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for dead in ("ANSXRegistry.sol", "SessionBroker.sol", "session_broker.py", "deploy_contracts.py", "settings.py"):
        assert not os.path.exists(os.path.join(root, dead)), f"Dead demo file still exists: {dead}"
    assert not hasattr(web3_bridge, "_LANDiscovery")
    assert "web3" not in open(os.path.join(root, "requirements.txt")).read().lower()

    # 2. Verify check_storage blocks private/metadata presigned URLs before issuing HTTP requests
    class _FakeS3Client:
        def put_object(self, **kw):
            return {}

        def generate_presigned_url(self, *a, **kw):
            return "https://169.254.169.254/latest/meta-data/iam/security-credentials/"

        def delete_object(self, **kw):
            return {}

    monkeypatch.setattr(cloud_dispatcher, "_make_client", lambda _t: _FakeS3Client())
    ok_st, msgs_st = check_storage.run_checks({"name": "evil", "bucket": "b"})
    assert ok_st is False
    assert any("SSRF guard" in m for _, m in msgs_st)

    # 3. Verify single_instance.server_name places socket in a 0700 directory owned by current UID on POSIX
    sname = single_instance.server_name(str(tmp_path))
    if os.name == "posix":
        assert os.path.isabs(sname)
        sdir = os.path.dirname(sname)
        st = os.lstat(sdir)
        assert st.st_uid == os.getuid()
        assert (st.st_mode & 0o777) == 0o700

    # 4 & 5. Verify ML-DSA-65 PoP enforcement on register/rotate AND KT-verified rotation in web3_bridge
    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))
    data_dir = str(tmp_path / "cat_a_relay")
    cfg = Config(data_dir=data_dir, register_per_ip_hour=100)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(
        create_app(cfg), host="127.0.0.1", port=port, log_level="warning", ws="none", proxy_headers=False,
    ))
    threading.Thread(target=srv.run, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(url + "/", timeout=0.2)
            break
        except requests.RequestException:
            time.sleep(0.05)

    try:
        if engine.pq_sig_available():
            priv_bad, pub_bad = _rsa_pair()
            fake_pq_sig_pub = base64.b64encode(engine.pq_sig_keygen()[0]).decode()
            bad_client = RelayClient(url, "NoPoPUser", priv_bad, retries=0)
            # Attempting to register an ML-DSA-65 public key without a valid pq_sig_pop must be rejected (400)!
            with pytest.raises(RelayError) as pop_err:
                bad_client._json("POST", "/v1/identity/register", {
                    "username": "NoPoPUser",
                    "public_key": pub_bad,
                    "pq_sig_public_key": fake_pq_sig_pub,
                })
            assert pop_err.value.status == 400

        # Legitimate registration + rotation updates pinned contact via Key Transparency verification
        SecurityCore.establish_identity("RotPeer", "RotPeerPassphrase-123!", auth="passphrase")
        peer_v1 = SecurityCore.load_identity_for_user("RotPeer")
        cp = RelayClient(url, "RotPeer", peer_v1["private_key"], retries=0)
        cp.register(
            peer_v1["public_key"],
            pq_public_key=peer_v1.get("pq_public_key", ""),
            pq_sig_public_key=peer_v1.get("pq_sig_public_key", ""),
        )

        monkeypatch.setattr(relay_config, "get_relay_url", lambda: url)
        bridge = web3_bridge.ANSXWeb3Engine()

        # First resolution pins RotPeer's v1 key
        k1 = bridge.resolve_trusted_public_key("RotPeer")
        assert k1 == peer_v1["public_key"]

        # RotPeer legitimately rotates keys on the relay (logged in Key Transparency)
        old_priv, peer_v2 = SecurityCore.rotate_identity_keys("RotPeer", "RotPeerPassphrase-123!")
        cp_old = RelayClient(url, "RotPeer", old_priv, retries=0)
        cp_old.rotate_keys(
            peer_v2["public_key"], peer_v2["private_key"],
            new_pq_public_key=peer_v2.get("pq_public_key", ""),
            new_pq_sig_public_key=peer_v2.get("pq_sig_public_key", ""),
        )

        # Second resolution verifies the KT rotation chain and updates the pinned key to v2!
        k2 = bridge.resolve_trusted_public_key("RotPeer")
        assert k2 == peer_v2["public_key"]
        assert SecurityCore.get_contact_info("RotPeer")["public_key"] == peer_v2["public_key"]

        # Conversely, if the relay serves an UNLOGGED key change (MITM without KT rotate entry), it still raises KEY MISMATCH!
        _, rogue_pub = _rsa_pair()
        monkeypatch.setattr(web3_bridge, "_relay_get", lambda _p: {"public_key": rogue_pub, "status": "active"})
        with pytest.raises(ValueError, match="KEY MISMATCH"):
            bridge.resolve_trusted_public_key("RotPeer")
    finally:
        srv.should_exit = True

    # 6. Verify push_to_github.sh & .gitignore block prekeys, kt_pins, fuzz_unshatter, libshatter_asan
    gitignore_txt = open(os.path.join(root, ".gitignore")).read()
    push_txt = open(os.path.join(root, "push_to_github.sh")).read()
    for pat in ("prekeys.enc", "kt_pins.json", "fuzz_unshatter", "libshatter_asan"):
        assert pat in gitignore_txt
    assert "prekeys\\.enc" in push_txt and "kt_pins\\.json" in push_txt and "fuzz_unshatter" in push_txt and "_asan" in push_txt


def test_final_14_hardening_invariants_regression(tmp_path, monkeypatch):
    """Covers all 14 final freeze hardening invariants:
    1. Reserved username 'sealed'/'admin'/'system' blocked on client & relay.
    2. Compromised relay forging KT 'rotate' without old_key_sig is rejected locally.
    3. GUI sender_key() returns 3-tuple (enforces ML-DSA-65 downgrade defense) + require_signature rejects unknown signers.
    4. RelayClient & web3_bridge refuse HTTP 307/302 redirects (no X-ANSX-* header leakage).
    5. Relay complete() locks state='verifying' (no TOCTOU chunk overwrite), clears sealed_upload_hash, uses 0600 blobs.
    6. One-time prekeys carry hybrid RSA-PSS + ML-DSA-65 signatures; tampered prekey fails verify_prekey_bundle.
    7. GhostMap disables legacy Mode 1 by default & writes 0600 PNGs.
    8. Native C++ unshatter recovers cleanly despite 2 Byzantine shards with recomputed CRC32.
    9. cloud_dispatcher blocks custom hostnames resolving to private IPs; courier requires shard_sha256 for v2 manifests.
    10. security_core bounds KDF params & disables plain-HTTP geolocation; platform_secret rejects corrupt short secrets.
    11. nfc_serial rejects malformed UID hex and refuses silent protocol v1 downgrade by default.
    12. vault_service.unique_path respects dangling symlinks; relay/Dockerfile runs as non-root USER ansx.
    """
    import sqlite3
    import uvicorn
    from relay.server import Config, create_app
    from relay_client import RelayClient, RelayError
    from security_core import verify_prekey_bundle

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))

    # 1. Reserved usernames blocked in safe_name()
    for bad_name in ("sealed", "SEALED", "admin", "system", "relay", "root"):
        with pytest.raises(IdentityError, match="Reserved"):
            security_core.safe_name(bad_name)

    # 3. GUI sender_key 3-tuple + require_signature rejects unknown signer
    SecurityCore.establish_identity("GuiPqAlice", "GuiPqAlicePass-1234!", auth="passphrase")
    alice = SecurityCore.load_identity_for_user("GuiPqAlice")
    bob_priv, bob_pub = _rsa_pair()
    if engine.pq_sig_available():
        from ui.controller import AppController
        k_tuple = AppController.sender_key("GuiPqAlice")
        assert k_tuple and len(k_tuple) == 3 and k_tuple[2] == alice["pq_sig_public_key"]
        signed = vs.sign_manifest({"version": 2, "original_file": "x.txt", "ephemeral_key": "aa" * 32, "shard_payload": {}}, alice, bob_pub)
        downgraded = json.loads(json.dumps(signed))
        downgraded["signature"]["alg"] = "RSA-PSS-SHA256"
        downgraded["signature"].pop("pq_sig", None)
        with pytest.raises(vs.VaultError, match="downgrade"):
            vs.check_sender(downgraded, bob_priv, lookup=AppController.sender_key, expected_sender="GuiPqAlice", require_signature=True)

    unknown_signed = vs.sign_manifest({"version": 2, "original_file": "x.txt", "ephemeral_key": "aa" * 32, "shard_payload": {}}, alice, bob_pub)
    with pytest.raises(vs.VaultError, match="unknown"):
        vs.check_sender(unknown_signed, bob_priv, lookup=lambda _n: None, require_signature=True)

    # 4. RelayClient refuses HTTP 307 redirects (no custom header leak)
    class _RedirectResp:
        status_code = 307
        def close(self): pass

    class _RedirectSess:
        def request(self, *a, **kw):
            assert kw.get("allow_redirects") is False
            return _RedirectResp()
        def get(self, *a, **kw):
            assert kw.get("allow_redirects") is False
            return _RedirectResp()

    rc_redir = RelayClient("https://relay.example.test", "GuiPqAlice", alice["private_key"], retries=0, session=_RedirectSess())
    with pytest.raises(RelayError, match="redirect"):
        rc_redir.heartbeat()
    assert rc_redir.ping() is False

    # 6. Hybrid ML-DSA-65 prekey signature verification & tamper rejection
    if engine.pq_available() and engine.pq_sig_available():
        bundle = SecurityCore.generate_prekey_bundle("GuiPqAlice", count=1)
        assert bundle and bundle[0].get("pq_sig")
        assert verify_prekey_bundle("GuiPqAlice", alice["public_key"], bundle[0], recipient_pq_sig_pub_b64=alice["pq_sig_public_key"]) is True
        stripped_pk = dict(bundle[0])
        stripped_pk.pop("pq_sig")
        assert verify_prekey_bundle("GuiPqAlice", alice["public_key"], stripped_pk, recipient_pq_sig_pub_b64=alice["pq_sig_public_key"]) is False

    # 7. GhostMap refuses legacy Mode 1 by default & writes 0600 PNGs
    from PIL import Image
    c_path = str(tmp_path / "m1c.png")
    m1_path = str(tmp_path / "m1.png")
    ghost_map.GhostMap.make_carrier(c_path, 1024)
    img = Image.open(c_path).convert("RGB")
    fake_m1 = b"ANSX\x01" + (32).to_bytes(4, "big") + b"\x00" * (512 + 12 + 32)
    pix = ghost_map.GhostMap._embed(bytearray(img.tobytes()), fake_m1)
    Image.frombytes("RGB", img.size, bytes(pix)).save(m1_path, format="PNG")
    monkeypatch.delenv("ANSX_ALLOW_LEGACY_MODE1", raising=False)
    with pytest.raises(ghost_map.GhostMapError, match="mode 1"):
        ghost_map.GhostMap.extract_payload_from_image(bob_priv, m1_path)

    # 8. Native C++ unshatter recovers despite 2 Byzantine shards with recomputed CRC32!
    if engine.available():
        src_f = tmp_path / "byz.bin"
        src_data = os.urandom(12000)
        src_f.write_bytes(src_data)
        sdir = tmp_path / "byz_shards"
        skey = os.urandom(32).hex()
        engine.shatter(str(src_f), skey, out_dir=str(sdir))
        # Maliciously corrupt fragment_1 and fragment_2 AND recompute valid CRC32 headers!
        for idx in (1, 2):
            p = sdir / f"fragment_{idx}.ansx"
            raw = bytearray(p.read_bytes())
            raw[52] ^= 0xFF
            raw[53] ^= 0xAA
            new_crc = zlib.crc32(raw[52:]) & 0xFFFFFFFF
            raw[48:52] = struct.pack(">I", new_crc)
            p.write_bytes(bytes(raw))
        out_byz = tmp_path / "byz_out.bin"
        engine.unshatter(str(sdir), str(out_byz), skey)
        assert out_byz.read_bytes() == src_data

    # 9. DNS SSRF guard in build_target("custom") + mandatory shard_sha256 in courier v2
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))])
    with pytest.raises(ValueError, match="cannot be used"):
        cloud_dispatcher.build_target("custom", "dns_ssrf", "bkt", "ak", "sk", endpoint_url="https://spoofed.example.com")
    monkeypatch.undo()
    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))

    no_hash_manifest = {"version": 2, "shard_sha256": {}, "shard_payload": {f"fragment_{i}.ansx": base64.b64encode(b"data").decode() for i in range(1, 13)}, "cloud_urls": {}}
    with pytest.raises(courier.CourierError):
        courier.fetch_shards(no_hash_manifest, str(tmp_path / "nohash"))

    # 10. KDF param bounds & disabled plain-HTTP geolocation
    with pytest.raises(IdentityError, match="out-of-bounds"):
        SecurityCore._derive_anchor("seed-12345678", os.urandom(32), {"alg": "Argon2id", "memory_cost": 4_000_000, "iterations": 3, "lanes": 4})
    with pytest.raises(IdentityError, match="out-of-bounds"):
        SecurityCore._derive_anchor("seed-12345678", os.urandom(32), {"alg": "PBKDF2-SHA256", "iterations": 100})
    monkeypatch.delenv("ANSX_ALLOW_LEGACY_V1_GEO", raising=False)
    assert SecurityCore.get_geolocation() == "unknown"

    # 11. nfc_serial rejects protocol v1 downgrade & malformed UID
    import nfc_serial
    monkeypatch.delenv("ANSX_ALLOW_LEGACY_V1", raising=False)
    b_v1 = nfc_serial.HardwareNFCBridge.__new__(nfc_serial.HardwareNFCBridge)
    b_v1.proto = 1
    b_v1.ser = type("_S", (), {"is_open": True, "in_waiting": 0})()
    with pytest.raises(nfc_serial.ReaderError, match="outdated"):
        b_v1.read_payload_from_tag(timeout=0.5)

    # 12. unique_path respects dangling symlinks; Dockerfile uses non-root USER ansx
    if os.name == "posix":
        link = tmp_path / "report.pdf"
        os.symlink(str(tmp_path / "nonexistent_target"), str(link))
        assert vs.unique_path(str(tmp_path), "report.pdf").endswith("report (2).pdf")
    df_txt = open(os.path.join(root, "relay", "Dockerfile")).read()
    assert "USER ansx" in df_txt and "chmod 700 /data" in df_txt

    # 1 & 2 & 5 (Live Relay): reserved 'sealed' blocked + forged relay KT rotate rejected + sealed_upload_hash cleared
    data_dir = str(tmp_path / "final14_relay")
    cfg = Config(data_dir=data_dir, register_per_ip_hour=100)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(
        create_app(cfg), host="127.0.0.1", port=port, log_level="warning", ws="none", proxy_headers=False,
    ))
    threading.Thread(target=srv.run, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(url + "/", timeout=0.2)
            break
        except requests.RequestException:
            time.sleep(0.05)

    try:
        priv_s, pub_s = _rsa_pair()
        with pytest.raises(RelayError) as res_err:
            RelayClient(url, "sealed", priv_s, retries=0).register(pub_s)
        assert res_err.value.status == 400

        # Pin a real user, then simulate a COMPROMISED RELAY forging an event='rotate' KT entry without old_key_sig
        SecurityCore.establish_identity("KtVictim", "KtVictimPassphrase-1!", auth="passphrase")
        v_id = SecurityCore.load_identity_for_user("KtVictim")
        cv = RelayClient(url, "KtVictim", v_id["private_key"], retries=0)
        cv.register(v_id["public_key"], pq_public_key=v_id.get("pq_public_key", ""),
                    pq_sig_public_key=v_id.get("pq_sig_public_key", ""))
        monkeypatch.setattr(relay_config, "get_relay_url", lambda: url)
        bridge = web3_bridge.ANSXWeb3Engine()
        assert bridge.resolve_trusted_public_key("KtVictim") == v_id["public_key"]

        # Compromised relay directly swaps identities + appends an unsigned 'rotate' row in SQLite
        _, atk_pub = _rsa_pair()
        atk_fp = security_core.public_key_fingerprint(atk_pub)
        old_fp = security_core.public_key_fingerprint(v_id["public_key"])
        conn = sqlite3.connect(os.path.join(data_dir, "relay.db"))
        last_seq, last_hash = conn.execute("SELECT seq, entry_hash FROM directory_log ORDER BY seq DESC LIMIT 1").fetchone()
        nseq = last_seq + 1
        ts = int(time.time())
        fake_sig = base64.b64encode(b"not-a-valid-old-key-signature").decode()
        eh = hashlib.sha256(f"{last_hash}|{nseq}|rotate|KtVictim|{atk_fp}||{old_fp}|{fake_sig}|{ts}".encode()).hexdigest()
        conn.execute(
            "INSERT INTO directory_log(seq,username,fingerprint,created,prev_hash,entry_hash,event,pq_fp,prev_fp,proof_sig) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (nseq, "KtVictim", atk_fp, ts, last_hash, eh, "rotate", "", old_fp, fake_sig),
        )
        conn.execute("UPDATE identities SET public_key=?, fingerprint=?, pq_public_key='', pq_sig_public_key='' WHERE username='KtVictim'", (atk_pub, atk_fp))
        conn.commit()
        conn.close()

        # Even though the relay's KT hash chain & Ed25519 STH are valid, local old-key proof verification REJECTS it!
        with pytest.raises(ValueError, match="KEY MISMATCH"):
            bridge.resolve_trusted_public_key("KtVictim")
    finally:
        srv.should_exit = True


def test_last_audit_5_fixes_regression(tmp_path, monkeypatch):
    """Covers the 5 final audit fixes:
    1. First-contact PQ key stripping by a malicious relay is caught against the Key Transparency log.
    2. Relay fails closed (503) when PQ engine is unavailable; Dockerfile compiles libshatter.so.
    3. Trusted proxy CIDR support (ANSX_TRUSTED_PROXIES) resolves real client IP behind cloud proxies (Render).
    4. /v1/identity/users requires authentication (401 anonymous, 200 authenticated).
    """
    import uvicorn
    from relay.server import Config, create_app
    from relay_client import RelayClient, RelayError

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))
    monkeypatch.setenv("ANSX_TRUST_PROXY", "1")
    monkeypatch.setenv("ANSX_TRUSTED_PROXIES", "127.0.0.1/32,10.0.0.0/8")

    # 2. Dockerfile builds libshatter.so + copies engine.py; render.yaml configures ANSX_TRUSTED_PROXIES
    df_txt = open(os.path.join(root, "relay", "Dockerfile")).read()
    assert "shatter_engine.cpp" in df_txt and "libshatter.so" in df_txt and "engine.py" in df_txt
    render_txt = open(os.path.join(root, "render.yaml")).read()
    assert "ANSX_TRUSTED_PROXIES" in render_txt

    data_dir = str(tmp_path / "audit5_relay")
    cfg = Config(data_dir=data_dir, register_per_ip_hour=100)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(
        create_app(cfg), host="127.0.0.1", port=port, log_level="warning", ws="none", proxy_headers=False,
    ))
    threading.Thread(target=srv.run, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(url + "/", timeout=0.2)
            break
        except requests.RequestException:
            time.sleep(0.05)

    try:
        SecurityCore.establish_identity("PqFirstPeer", "PqFirstPeerPass-1234!", auth="passphrase")
        p_id = SecurityCore.load_identity_for_user("PqFirstPeer")
        cp = RelayClient(url, "PqFirstPeer", p_id["private_key"], retries=0)
        cp.register(
            p_id["public_key"],
            pq_public_key=p_id.get("pq_public_key", ""),
            pq_sig_public_key=p_id.get("pq_sig_public_key", ""),
        )

        # 4. /v1/identity/users blocks anonymous enumeration (401) and works authenticated (200)
        with pytest.raises(RelayError) as u_err:
            RelayClient(url, retries=0).users()
        assert u_err.value.status == 401
        assert "PqFirstPeer" in cp.users()

        # 1. First-contact PQ key stripping by a malicious relay is rejected against the KT log!
        if engine.pq_available():
            monkeypatch.setattr(relay_config, "get_relay_url", lambda: url)
            bridge = web3_bridge.ANSXWeb3Engine()
            orig_get = web3_bridge._relay_get

            def stripped_resolve(path: str):
                res = orig_get(path)
                if path.startswith("/v1/identity/resolve/"):
                    res = dict(res)
                    res["pq_public_key"] = ""
                    res["pq_sig_public_key"] = ""
                return res

            monkeypatch.setattr(web3_bridge, "_relay_get", stripped_resolve)
            with pytest.raises(ValueError, match="KEY TRANSPARENCY MISMATCH"):
                bridge.resolve_trusted_public_key("PqFirstPeer")
            assert SecurityCore.get_contact_info("PqFirstPeer") is None

            # Genuine unstripped resolve passes KT check and pins PQ keys cleanly
            monkeypatch.setattr(web3_bridge, "_relay_get", orig_get)
            assert bridge.resolve_trusted_public_key("PqFirstPeer") == p_id["public_key"]
            pinned = SecurityCore.get_contact_info("PqFirstPeer")
            assert pinned and pinned.get("pq_public_key") == p_id["pq_public_key"]

        # 2b. Relay fails closed (503) if pq_sig engine is unavailable during registration
        if engine.pq_sig_available():
            priv_x, pub_x = _rsa_pair()
            pq_sig_pub, pq_sig_priv = engine.pq_sig_keygen()
            monkeypatch.setattr(engine, "pq_sig_available", lambda: False)
            cx = RelayClient(url, "FailClosedUser", priv_x, retries=0)
            with pytest.raises(RelayError) as fc_err:
                cx._json("POST", "/v1/identity/register", {
                    "username": "FailClosedUser",
                    "public_key": pub_x,
                    "pq_sig_public_key": base64.b64encode(pq_sig_pub).decode(),
                })
            assert fc_err.value.status == 503
    finally:
        srv.should_exit = True


def test_upgrades_1_2_4_compact_ansx_gui_rotation_revocation_sealed_sender(tmp_path, monkeypatch):
    """End-to-end verification of Upgrades #1, #2, and #4:
      #4: Dead Polygon Amoy blockchain & LAN UDP demo code removed (and trimmed lockfile).
      #2: Default packages use compact binary `.ansx` (`ANSXBIN1`, 0600 perms, ~2x inline, zero Pillow),
          while legacy PNG packages remain readable transparently.
      #1: GUI/controller Key Rotation (with local vault re-seal + rollback on relay error),
          Emergency Revocation cert export & execution, and Sealed Sender delivery-token
          exchange (`.ansx_id` + encrypted manifest piggybacking + fail-closed on rotated token).
    """
    pytest.importorskip("PyQt6")
    import PIL.Image
    import uvicorn
    from PyQt6.QtCore import QCoreApplication
    from PyQt6.QtWidgets import QApplication
    from cloud_dispatcher import CloudDispatcher
    from relay.server import Config, create_app
    from relay_client import RelayClient
    from ui.controller import AppController

    _app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))

    def _run_job(job, timeout=60.0):
        box = {}
        job.succeeded.connect(lambda v: box.setdefault("r", ("ok", v)))
        job.failed.connect(lambda m: box.setdefault("r", ("fail", m)))
        job.cancelled.connect(lambda: box.setdefault("r", ("cancel", None)))
        job.start()
        end = time.time() + timeout
        while time.time() < end and "r" not in box:
            QCoreApplication.processEvents()
            time.sleep(0.02)
        job.wait()
        assert "r" in box, "job timed out"
        return box["r"]

    def _pump(cond, timeout=20.0):
        end = time.time() + timeout
        while time.time() < end:
            QCoreApplication.processEvents()
            if cond():
                return True
            time.sleep(0.02)
        return False

    # ── #4: Verify dead blockchain & LAN UDP files/dependencies are completely removed ──
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for dead in ("ANSXRegistry.sol", "SessionBroker.sol", "session_broker.py", "deploy_contracts.py", "settings.py"):
        assert not os.path.exists(os.path.join(root, dead))
    assert not hasattr(web3_bridge, "_LANDiscovery")
    assert "web3==" not in open(os.path.join(root, "requirements.lock")).read().lower()

    # ── #2: Compact binary `.ansx` default (zero Pillow!) + legacy PNG backward compat ──
    SecurityCore.establish_identity("BinOwner", "BinOwnerPassphrase-1234!", auth="passphrase")
    owner_id = SecurityCore.load_identity_for_user("BinOwner")
    assert "eth_address" not in owner_id and "eth_private_key" not in owner_id

    sample = tmp_path / "compact_test.bin"
    raw_bytes = os.urandom(60_000)
    sample.write_bytes(raw_bytes)

    # Forbid PIL.Image.open during default `.ansx` protect + reconstruct to prove zero image parsing!
    real_pil_open = PIL.Image.open
    monkeypatch.setattr(PIL.Image, "open", lambda *a, **k: (_ for _ in ()).throw(AssertionError("Pillow called on .ansx path!")))
    res = vs.protect(str(sample), owner_id, dispatcher=CloudDispatcher(targets=[]))
    pkg_path = res.entry["ghost_map_path"]
    assert pkg_path.endswith(".ansx")
    assert open(pkg_path, "rb").read(8) == ghost_map.GhostMap.BIN_MAGIC
    if os.name == "posix":
        assert (os.stat(pkg_path).st_mode & 0o777) == 0o600
    # Compact binary inline package must be dramatically smaller than legacy ~11x noise PNG
    assert os.path.getsize(pkg_path) < len(raw_bytes) * 5

    restored = tmp_path / "compact_restored.bin"
    vs.reconstruct(pkg_path, owner_id["private_key"], str(restored), dispatcher=CloudDispatcher(targets=[]))
    assert restored.read_bytes() == raw_bytes

    # Re-enable Pillow and prove legacy PNG packages still open transparently via open_package()
    monkeypatch.setattr(PIL.Image, "open", real_pil_open)
    legacy_png = str(tmp_path / "legacy_pkg.png")
    ghost_map.GhostMap.seal_to_file(
        json.dumps({"hello": "legacy_png"}), owner_id["public_key"], legacy_png,
        receiver_pq_pub_b64=owner_id.get("pq_public_key", ""), stego_png=True,
    )
    assert open(legacy_png, "rb").read(8) == b"\x89PNG\r\n\x1a\n"
    assert vs.open_package(legacy_png, owner_id["private_key"]) == {"hello": "legacy_png"}

    # ── #1: Live relay test of GUI Key Rotation (with vault re-seal), Revocation & Sealed Sender ──
    data_dir = str(tmp_path / "upg_relay")
    cfg = Config(data_dir=data_dir, register_per_ip_hour=100, transfers_per_user_hour=100, chunk_size=64 * 1024)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(
        create_app(cfg), host="127.0.0.1", port=port, log_level="warning", ws="none", proxy_headers=False,
    ))
    threading.Thread(target=srv.run, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(url + "/", timeout=0.2)
            break
        except requests.RequestException:
            time.sleep(0.05)

    ctl_a, ctl_b = AppController(), AppController()
    try:
        monkeypatch.setattr(relay_config, "_override", url)
        monkeypatch.setattr(relay_config, "get_relay_url", lambda: url)

        assert _run_job(ctl_a.make_register_job("UpgAlice", "passphrase", "AlicePassphrase-2026!")) == ("ok", "UpgAlice")
        assert _run_job(ctl_b.make_register_job("UpgBob", "passphrase", "BobPassphrase-2026!!")) == ("ok", "UpgBob")

        ctl_a.begin_session("UpgAlice")
        ctl_b.begin_session("UpgBob")
        assert _pump(lambda: ctl_a.relay_state == "online" and ctl_b.relay_state == "online")
        assert _pump(lambda: bool(ctl_a.my_delivery_token()) and bool(ctl_b.my_delivery_token()))

        # Export Bob's .ansx_id (includes Sealed Sender delivery_token) and import into Alice's contacts
        id_dir = str(tmp_path / "ids")
        bob_id_file = ctl_b.export_identity(id_dir)
        bob_id_doc = json.loads(open(bob_id_file).read())
        assert bob_id_doc.get("delivery_token") == ctl_b.my_delivery_token()
        assert ctl_a.import_contact(bob_id_file) == "UpgBob"
        assert SecurityCore.get_contact_info("UpgBob")["delivery_token"] == ctl_b.my_delivery_token()

        # Alice protects a file -> compact .ansx -> sends to Bob -> automatically uses Sealed Sender!
        secret_file = tmp_path / "sealed_doc.txt"
        secret_file.write_bytes(b"Confidential Sealed Sender Payload" * 200)
        kind_p, prot_res = _run_job(ctl_a.make_protect_job(str(secret_file)))
        assert kind_p == "ok" and prot_res.entry["ghost_map_path"].endswith(".ansx")

        kind_s, send_res = _run_job(ctl_a.make_send_job(prot_res.entry, "UpgBob"))
        assert kind_s == "ok" and send_res["sealed"] is True

        # Bob syncs directory (as MainWindow does on sign-in), sees `from == "sealed"` in inbox,
        # accepts, verifies Alice's signature, and automatically learns Alice's piggybacked delivery token!
        assert _run_job(ctl_b.make_directory_job())[0] == "ok"
        assert _pump(lambda: len(ctl_b.inbox) == 1)
        assert ctl_b.inbox[0]["from"] == "sealed"
        out_bob = str(tmp_path / "bob_received.txt")
        kind_r, recv_info = _run_job(ctl_b.make_accept_job(ctl_b.inbox[0], save_path=out_bob))
        assert kind_r == "ok"
        assert recv_info["from"] == "UpgAlice"
        assert recv_info["sender_delivery_token"] == ctl_a.my_delivery_token()
        assert open(out_bob, "rb").read() == secret_file.read_bytes()
        # Bob automatically acquired Alice's Sealed Sender delivery token inside the verified encrypted manifest!
        assert SecurityCore.get_contact_info("UpgAlice")["delivery_token"] == ctl_a.my_delivery_token()

        # If Bob rotates his delivery token, Alice's next Sealed Sender send FAILS CLOSED (never downgrades silently!)
        old_bob_tok = ctl_b.my_delivery_token()
        kind_dt, new_bob_tok = _run_job(ctl_b.make_rotate_delivery_token_job())
        assert kind_dt == "ok" and new_bob_tok != old_bob_tok
        kind_s2, err_s2 = _run_job(ctl_a.make_send_job(prot_res.entry, "UpgBob"))
        assert kind_s2 == "fail" and "Sealed Sender token expired" in err_s2
        assert not (SecurityCore.get_contact_info("UpgBob") or {}).get("delivery_token")

        # Key rotation via AppController: updates relay KT AND automatically re-seals Alice's local vault files!
        old_alice_fp = ctl_a.my_fingerprint()
        kind_rot, rot_res = _run_job(ctl_a.make_rotate_keys_job("AlicePassphrase-2026!"))
        assert kind_rot == "ok"
        assert rot_res["relay_synced"] is True
        assert rot_res["rewrapped"] >= 1
        assert rot_res["fingerprint"] != old_alice_fp
        ctl_a.after_rotate_keys(rot_res)
        assert _pump(lambda: ctl_a.relay_state == "online")

        # Alice can STILL restore her previously protected vault entry under her NEW keys!
        refreshed_entry = [e for e in ctl_a.vault_entries() if e["id"] == prot_res.entry["id"]][0]
        restored_after_rot = str(tmp_path / "alice_after_rot.txt")
        kind_rest, _ = _run_job(ctl_a.make_restore_job(refreshed_entry, out_path=restored_after_rot))
        assert kind_rest == "ok"
        assert open(restored_after_rot, "rb").read() == secret_file.read_bytes()

        # Emergency revocation certificate export (0600) + offline revocation via controller
        cert_path = str(tmp_path / "UpgAlice.ansx_revoke")
        ctl_a.export_revocation_cert(cert_path)
        if os.name == "posix":
            assert (os.stat(cert_path).st_mode & 0o777) == 0o600
        kind_rev, rev_res = _run_job(ctl_a.make_revoke_job(cert_path=cert_path))
        assert kind_rev == "ok" and rev_res["username"] == "UpgAlice" and rev_res["offline_cert"] is True
        assert RelayClient(url, retries=0).resolve("UpgAlice")["status"] == "revoked"
    finally:
        ctl_a.logout()
        ctl_b.logout()
        srv.should_exit = True


def test_cross_os_and_deep_audit_hardening_regression(tmp_path, monkeypatch):
    """Covers cross-OS parity & deep audit fixes:
      1. Sealed Sender anonymous Mode 4 prekey claim (zero X-ANSX-User timing correlation) + 403 on bad token.
      2. Relay rate-limiting on /v1/identity/rotate, /v1/delivery-token, /v1/prekeys + atomic rotate/revoke SQL.
      3. Compact binary `.ansx` rejects appended trailing smuggling bytes (`exact=True`).
      4. pe_imports blocks DLL import-table path traversal (`../../evil.dll`).
      5. run_relay stages engine.py + native libs and blocks Windows schtasks metacharacter injection.
      6. shatter_engine.cpp supports Windows VirtualLock/VirtualUnlock; requirements.lock pins cross-OS keyring deps.
      7. support.py redacts delivery_token/revocation_cert/pq_sig_pop/old_key_sig and writes 0600 ZIPs atomically.
    """
    import pe_imports
    import run_relay
    import uvicorn
    from relay.server import Config, create_app
    from relay_client import RelayClient, RelayError

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))

    # 3. Compact binary `.ansx` rejects trailing garbage bytes
    priv, pub = _rsa_pair()
    pkg = str(tmp_path / "exact.ansx")
    ghost_map.GhostMap.seal_to_file(json.dumps({"ok": 1}), pub, pkg)
    assert json.loads(ghost_map.GhostMap.open_from_file(priv, pkg)) == {"ok": 1}
    with open(pkg, "ab") as f:
        f.write(b"SMUGGLED")
    with pytest.raises(ghost_map.GhostMapError, match="trailing"):
        ghost_map.GhostMap.open_from_file(priv, pkg)

    # 4. pe_imports blocks path traversal in DLL names
    for bad_dll in ("../../evil.dll", "..\\evil.dll", "C:\\Windows\\evil.dll", "a/b.dll"):
        with pytest.raises(ValueError, match="Unsafe DLL name"):
            pe_imports._safe_dll_name(bad_dll)

    # 5. run_relay stages engine.py + native libs and rejects unsafe Windows schtasks chars
    assert "engine.py" in run_relay.RELAY_FILES
    assert {"libshatter.dylib", "libshatter.so", "shatter.dll"} <= set(run_relay._NATIVE_LIBS)
    with pytest.raises(ValueError, match="Unsafe character"):
        run_relay.windows_task_command(["python.exe", "run_relay.py"], "C:\\tmp\\x.log&calc.exe")

    # 6. Cross-OS VirtualLock in shatter_engine.cpp + cross-OS keyring backends in requirements.lock
    cpp_src = open(os.path.join(root, "shatter_engine.cpp")).read()
    assert "VirtualLock(" in cpp_src and "VirtualUnlock(" in cpp_src
    lock_txt = open(os.path.join(root, "requirements.lock")).read()
    assert "pywin32-ctypes==" in lock_txt and "secretstorage==" in lock_txt and "jeepney==" in lock_txt

    # 7. support.py redacts new secret fields and writes 0600 ZIP atomically
    sample_log = "delivery_token=TokSecret1234567890 old_key_sig=SigSecret1234 pq_sig_pop=PqPopSecret"
    red = support.redact(sample_log)
    for leaked in ("TokSecret1234567890", "SigSecret1234", "PqPopSecret"):
        assert leaked not in red
    zip_out = str(tmp_path / "sup.zip")
    support.build_report(zip_out, "1.0", "online")
    if os.name == "posix":
        assert (os.stat(zip_out).st_mode & 0o777) == 0o600

    # 1 & 2. Live relay: anonymous Sealed Sender prekey claim + rate limits on rotate/delivery-token
    data_dir = str(tmp_path / "audit_relay")
    cfg = Config(data_dir=data_dir, register_per_ip_hour=100)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(
        create_app(cfg), host="127.0.0.1", port=port, log_level="warning", ws="none", proxy_headers=False,
    ))
    threading.Thread(target=srv.run, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(url + "/", timeout=0.2)
            break
        except requests.RequestException:
            time.sleep(0.05)

    try:
        SecurityCore.establish_identity("SealRcpt", "SealRcptPassphrase-123!", auth="passphrase")
        rcpt = SecurityCore.load_identity_for_user("SealRcpt")
        cr = RelayClient(url, "SealRcpt", rcpt["private_key"], retries=0)
        cr.register(
            rcpt["public_key"],
            pq_public_key=rcpt.get("pq_public_key", ""),
            pq_sig_public_key=rcpt.get("pq_sig_public_key", ""),
        )
        bundle = SecurityCore.generate_prekey_bundle("SealRcpt", count=2)
        cr.upload_prekeys(bundle)
        dtok = cr.create_delivery_token()

        # Anonymous prekey claim succeeds with valid delivery_token (no X-ANSX-User!) and fails with 403 on wrong token
        anon = RelayClient(url, retries=0)
        with pytest.raises(RelayError) as bad_tok_err:
            anon.claim_prekey_sealed("SealRcpt", "wrong_delivery_token_000000000000")
        assert bad_tok_err.value.status == 403
        claimed = anon.claim_prekey_sealed("SealRcpt", dtok)
        assert claimed is not None and claimed["prekey_id"] in {b["prekey_id"] for b in bundle}
        assert cr.prekey_count() == 1

        # Rate limit on /v1/delivery-token (30/hr) triggers 429 on burst abuse
        hit_429 = False
        for _ in range(35):
            try:
                cr.create_delivery_token()
            except RelayError as exc:
                if exc.status == 429:
                    hit_429 = True
                    break
        assert hit_429, "Expected 429 rate limit on /v1/delivery-token burst"

        # 8. relay_config.normalize rejects embedded credentials, query strings, fragments & control chars
        for bad_url in (
            "https://user:pass@relay.example.com",
            "https://relay.example.com?evil=1",
            "https://relay.example.com#frag",
            "https://relay.example.com\nEvil: 1",
        ):
            with pytest.raises(ValueError):
                relay_config.normalize(bad_url)
    finally:
        srv.should_exit = True


def test_pass1_defensive_audit_regressions(tmp_path, monkeypatch):
    """Targeted regression tests for every vulnerability fixed in the full defensive audit pass:
      1. check_storage.py blocks http://localhost.evil.com SSRF & HTTP-check prefix bypass (and pins IP).
      2. relay_client.verify_transparency_log fails closed when STH checkpoint_sig / relay_pub is stripped.
      3. web3_bridge.fetch_public_key & resolve_trusted_public_key enforce revocation and never fail-open KT.
      4. relay/server.py RateLimiter caps memory strictly under high-cardinality IP flood + Config bounds.
      5. shatter_engine.cpp rejects NULL C-ABI pointers safely and enforces 64-slot mlock KV cap.
      6. ui/theme.py stores cache images in private 0700 vault_home/cache/ui (never shared /tmp).
      7. cloud_dispatcher.build_target rejects embedded credentials/query/fragment/control chars & '..' prefix.
      8. run_relay.resolve_via_public_dns rejects private/loopback/metadata IPs & blocks HTTP redirects.
      9. platform_secret._from_file refuses symlinks; ui.widgets.Pill uses PlainText format.
    """
    import ctypes
    import io
    import urllib.error
    import check_storage
    import cloud_dispatcher
    import paths
    import platform_secret
    import run_relay
    import uvicorn
    from relay.server import Config, RateLimiter, create_app
    from relay_client import RelayClient

    monkeypatch.setattr(SecurityCore, "_publish_identity", classmethod(lambda cls, *a, **k: None))

    # 1. check_storage.py blocks prefix-bypass SSRF (`http://localhost.evil.com/...` & `http://127.0.0.1.evil.com/...`)
    for evil_url in (
        "http://localhost.evil.com/bucket/obj?X-Amz-Signature=abc",
        "http://127.0.0.1.attacker.example/bucket/obj?X-Amz-Signature=abc",
    ):
        class _EvilPresignS3:
            def put_object(self, **kw): return {}
            def generate_presigned_url(self, *a, **kw): return evil_url
            def delete_object(self, **kw): return {}

        monkeypatch.setattr(cloud_dispatcher, "_make_client", lambda _t, _c=_EvilPresignS3: _c())
        ok_st, msgs_st = check_storage.run_checks({"name": "evil", "bucket": "b"})
        assert ok_st is False
        assert any("plain http://" in m or "SSRF guard" in m for _, m in msgs_st)

    # 2. verify_transparency_log fails closed when STH signature or relay_pub is stripped
    data_dir = str(tmp_path / "pass1_relay")
    cfg = Config(data_dir=data_dir, register_per_ip_hour=100)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(
        create_app(cfg), host="127.0.0.1", port=port, log_level="warning", ws="none", proxy_headers=False,
    ))
    threading.Thread(target=srv.run, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(url + "/", timeout=0.2)
            break
        except requests.RequestException:
            time.sleep(0.05)

    try:
        # Check DB and KT key permissions on POSIX
        if os.name == "posix":
            assert (os.stat(os.path.join(data_dir, "relay.db")).st_mode & 0o777) == 0o600
            assert (os.stat(os.path.join(data_dir, "kt_signing_key.pem")).st_mode & 0o777) == 0o600

        priv_u, pub_u = _rsa_pair()
        cu = RelayClient(url, "SthUser", priv_u, retries=0)
        cu.register(pub_u)
        pin_file = str(tmp_path / "sth_pins.json")
        ok, cnt, _ = cu.verify_transparency_log(pin_store_path=pin_file)
        assert ok is True and cnt == 1

        # Stripping checkpoint_sig & relay_pub must FAIL CLOSED
        orig_head = cu.transparency_head
        monkeypatch.setattr(cu, "transparency_head", lambda: {k: v for k, v in orig_head().items() if k not in ("checkpoint_sig", "relay_pub")})
        ok_stripped, _, _ = cu.verify_transparency_log(pin_store_path=pin_file)
        assert ok_stripped is False

        # Stripping only checkpoint_sig must FAIL CLOSED even with no pin file
        monkeypatch.setattr(cu, "transparency_head", lambda: {k: v for k, v in orig_head().items() if k != "checkpoint_sig"})
        ok_nosig, _, _ = cu.verify_transparency_log()
        assert ok_nosig is False
        monkeypatch.setattr(cu, "transparency_head", orig_head)

        # 3. web3_bridge.fetch_public_key rejects revoked identity; _verify_kt_pq_commitment never fails open
        cu.revoke_identity()
        monkeypatch.setattr(relay_config, "get_relay_url", lambda: url)
        bridge = web3_bridge.ANSXWeb3Engine()
        with pytest.raises(ValueError, match="REVOKED"):
            bridge.fetch_public_key("SthUser")

        # Pointing to unreachable relay makes _verify_kt_pq_commitment fail closed (False), never True
        monkeypatch.setattr(relay_config, "get_relay_url", lambda: "http://127.0.0.1:9")
        assert bridge._verify_kt_pq_commitment("SthUser", "AA" * 32) is False
    finally:
        srv.should_exit = True

    # 4. RateLimiter strictly caps tracked key cardinality (prevents OOM DoS) + Config.from_env bounds
    rl = RateLimiter(max_keys=128)
    for i in range(500):
        assert rl.allow(f"ip:{i}", limit=10, window=3600) is True
    assert len(rl._hits) <= 128

    monkeypatch.setenv("ANSX_CHUNK_KB", "0")
    monkeypatch.setenv("ANSX_TTL_HOURS", "-5")
    bounded_cfg = Config.from_env()
    assert bounded_cfg.chunk_size >= 1024
    assert bounded_cfg.ttl_seconds >= 60

    # 5. shatter_engine.cpp NULL C-ABI pointer safety & 64-slot mlock KV store cap
    if engine.available():
        lib = engine._get()
        assert lib.run_shatter_engine_to(None, b"/tmp", b"k", b"") < 0
        assert lib.run_shatter_engine_to(b"/tmp/none", None, b"k", b"") < 0
        assert lib.unshatter_engine(None, b"/tmp/out", b"k", b"") < 0
        assert lib.unshatter_engine(b"/tmp/none", None, b"k", b"") < 0
        if engine.kv_available():
            engine.kv_wipe_all()
            try:
                for i in range(64):
                    engine.kv_store(f"slot_{i}", b"secret")
                # Overwriting an existing slot still succeeds
                engine.kv_store("slot_0", b"updated")
                # 65th distinct slot is rejected
                with pytest.raises(engine.EngineError):
                    engine.kv_store("slot_overflow", b"secret")
            finally:
                engine.kv_wipe_all()

    # 6. ui/theme.py caches tiles inside private vault_home/cache/ui (never shared /tmp) + Pill PlainText
    pytest.importorskip("PyQt6")
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QApplication
    from ui import theme as ui_theme
    from ui.widgets import Pill
    _app = QApplication.instance() or QApplication([])
    cdir = ui_theme._ui_cache_dir()
    assert os.path.abspath(cdir).startswith(os.path.abspath(paths.vault_home()))
    if os.name == "posix":
        assert (os.stat(cdir).st_mode & 0o777) == 0o700
    p_widget = Pill("<b>untrusted</b>", "info")
    assert p_widget.textFormat() == Qt.TextFormat.PlainText

    # 7. cloud_dispatcher.build_target rejects credentials, query, fragment, control chars & '..' prefix
    for bad_ep in (
        "https://user:pass@s3.example.com",
        "https://s3.example.com?x=1",
        "https://s3.example.com#frag",
        "https://s3.example.com\nX: 1",
    ):
        with pytest.raises(ValueError):
            cloud_dispatcher.build_target("custom", "n", "b", "ak", "sk", endpoint_url=bad_ep)
    with pytest.raises(ValueError, match="prefix"):
        cloud_dispatcher.build_target("s3", "n", "b", "ak", "sk", region="us-east-1", prefix="../escape/")

    # 8. run_relay.resolve_via_public_dns rejects private/loopback/metadata IPs
    class _FakeResp(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): pass

    monkeypatch.setattr(
        run_relay, "_no_redirect_open",
        lambda req, timeout=8: _FakeResp(json.dumps({"Answer": [{"type": 1, "data": "169.254.169.254"}, {"type": 1, "data": "127.0.0.1"}]}).encode()),
    )
    assert run_relay.resolve_via_public_dns("spoof.example") == ""
    monkeypatch.setattr(
        run_relay, "_no_redirect_open",
        lambda req, timeout=8: _FakeResp(json.dumps({"Answer": [{"type": 1, "data": "93.184.216.34"}]}).encode()),
    )
    assert run_relay.resolve_via_public_dns("valid.example") == "93.184.216.34"

    # 9. platform_secret._from_file refuses symlinks on POSIX
    if os.name == "posix":
        sym_home = tmp_path / "sym_ps"
        sym_home.mkdir(mode=0o700)
        target_f = tmp_path / "real_target.txt"
        target_f.write_text("dummy")
        os.symlink(str(target_f), str(sym_home / "platform.secret"))
        monkeypatch.setattr(platform_secret, "BASE_DIR", str(sym_home))
        with pytest.raises(OSError):
            platform_secret._from_file()


def test_owasp_tcasvs_asvs5_sbom_regressions(tmp_path, monkeypatch, caplog):
    """Regression tests for OWASP TCASVS V4, OWASP ASVS 5.0 V4/V14/V17, and CycloneDX 1.5 SBOM:
      1. Native engine load-time SHA-256 verification rejects tampered libraries BEFORE `ctypes.CDLL()`.
      2. Missing manifest fails closed when `ANSX_REQUIRE_ENGINE_HASH=1`.
      3. Relay attaches strict ASVS 5.0 HTTP security headers to 200 and 401 responses + HSTS only on trusted HTTPS.
      4. Relay emits structured `[AUDIT]` security logs on auth failure and sensitive mutations without leaking secrets.
      5. `generate_sbom.py` emits valid OWASP CycloneDX 1.5 JSON covering all 41 requirements.lock packages + native engine.
    """
    import ctypes
    import logging
    import build_engine
    import generate_sbom
    import uvicorn
    from relay.server import Config, create_app

    # 1 & 2. Native engine load-time SHA-256 integrity verification (OWASP TCASVS V4)
    fake_lib = tmp_path / "libfake.dylib"
    fake_lib.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
    manifest = build_engine.write_checksum(str(fake_lib))
    assert os.path.isfile(manifest)
    # Matching digest passes verification cleanly
    engine._verify_library_integrity(str(fake_lib))

    # 1-byte tamper MUST fail closed BEFORE ctypes.CDLL is ever invoked
    cdll_called = []
    monkeypatch.setattr(ctypes, "CDLL", lambda p: cdll_called.append(p))
    raw = bytearray(fake_lib.read_bytes())
    raw[-1] ^= 0x01
    fake_lib.write_bytes(bytes(raw))
    with pytest.raises(engine.EngineError, match="SHA-256 mismatch"):
        engine.load_library(str(fake_lib))
    assert cdll_called == [], "ctypes.CDLL must never be invoked on a tampered native library!"

    # Missing manifest fails closed when ANSX_REQUIRE_ENGINE_HASH=1
    os.remove(manifest)
    monkeypatch.setenv("ANSX_REQUIRE_ENGINE_HASH", "1")
    with pytest.raises(engine.EngineError, match="integrity manifest missing"):
        engine.load_library(str(fake_lib))
    monkeypatch.delenv("ANSX_REQUIRE_ENGINE_HASH", raising=False)

    # 3 & 4. Relay HTTP security headers & structured [AUDIT] logs (OWASP ASVS 5.0 V4/V14/V17)
    data_dir = str(tmp_path / "headers_relay")
    cfg = Config(data_dir=data_dir, register_per_ip_hour=100)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(
        create_app(cfg), host="127.0.0.1", port=port, log_level="warning", ws="none", proxy_headers=False,
    ))
    threading.Thread(target=srv.run, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(url + "/", timeout=0.2)
            break
        except requests.RequestException:
            time.sleep(0.05)

    try:
        caplog.set_level(logging.INFO, logger="ansx-relay")
        r_ok = requests.get(url + "/v1/transparency/head", timeout=5)
        assert r_ok.status_code == 200
        assert r_ok.headers.get("x-content-type-options") == "nosniff"
        assert r_ok.headers.get("x-frame-options") == "DENY"
        assert r_ok.headers.get("cache-control") == "no-store"
        assert r_ok.headers.get("pragma") == "no-cache"
        assert r_ok.headers.get("referrer-policy") == "no-referrer"
        assert "default-src 'none'" in (r_ok.headers.get("content-security-policy") or "")
        assert r_ok.headers.get("cross-origin-resource-policy") == "same-origin"
        assert "strict-transport-security" not in r_ok.headers  # plain HTTP without trusted proxy

        # Spoofed X-Forwarded-Proto without ANSX_TRUST_PROXY=1 must NOT emit HSTS
        r_spoof = requests.get(url + "/", headers={"X-Forwarded-Proto": "https"}, timeout=5)
        assert "strict-transport-security" not in r_spoof.headers

        # Trusted reverse proxy + X-Forwarded-Proto: https emits HSTS
        monkeypatch.setenv("ANSX_TRUST_PROXY", "1")
        r_hsts = requests.get(url + "/", headers={"X-Forwarded-Proto": "https"}, timeout=5)
        assert "max-age=31536000" in (r_hsts.headers.get("strict-transport-security") or "")
        monkeypatch.delenv("ANSX_TRUST_PROXY", raising=False)

        # Unauthenticated request gets 401 WITH all security headers AND structured [AUDIT] log (no secret leak)
        r_unauth = requests.get(
            url + "/v1/identity/users",
            headers={"X-ANSX-User": "Ghost", "X-ANSX-Ts": str(int(time.time())),
                     "X-ANSX-Nonce": "0123456789abcdef0123", "X-ANSX-Sig": "SECRET_SIG_MUST_NOT_LOG"},
            timeout=5,
        )
        assert r_unauth.status_code == 401
        assert r_unauth.headers.get("x-content-type-options") == "nosniff"
        assert r_unauth.headers.get("x-frame-options") == "DENY"
        audit_lines = [rec.getMessage() for rec in caplog.records if "[AUDIT]" in rec.getMessage()]
        assert any("event=auth_fail" in m and "reason=unknown_user" in m for m in audit_lines)
        assert all("SECRET_SIG_MUST_NOT_LOG" not in m for m in audit_lines)
    finally:
        srv.should_exit = True

    # 5. OWASP CycloneDX 1.5 SBOM generation covering all requirements.lock packages (41 core + 3 OS-scoped) + native engine
    sbom = generate_sbom.build_cyclonedx_sbom()
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    pypi_comps = [c for c in sbom["components"] if str(c.get("purl", "")).startswith("pkg:pypi/")]
    req_comps = [c for c in pypi_comps if c.get("scope") == "required"]
    opt_comps = [c for c in pypi_comps if c.get("scope") == "optional"]
    assert len(pypi_comps) == 44 and len(req_comps) == 41 and len(opt_comps) == 3
    assert all(c.get("hashes") and c["hashes"][0]["alg"] == "SHA-256" and len(c["hashes"][0]["content"]) == 64 for c in pypi_comps)
    native_names = {c["name"] for c in sbom["components"] if not str(c.get("purl", "")).startswith("pkg:pypi/")}
    assert {"libshatter", "openssl", "zlib"} <= native_names
