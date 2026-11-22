"""
ghost_map.py — A.N.Sx Vault | encrypted package container (compact binary `.ansx` default + optional PNG stego)

Confidentiality comes purely from cryptography:
  * Mode 4 (Forward-Secret Hybrid PQ / PQXDH):
      RSA-4096-OAEP + Ephemeral X25519 + Ephemeral NIST FIPS 203 ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM
      with bucketed ciphertext padding (hides exact payload sizes from the relay).
  * Mode 3 (Hybrid Post-Quantum):
      RSA-4096-OAEP + NIST FIPS 203 ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM + bucketed padding.
  * Mode 2 (Classical):
      RSA-4096-OAEP + AES-256-GCM (compatibility for peers without PQ keys).
  * Legacy modes 0/1 are read-only and disabled by default.

Container formats:
  * Compact binary `.ansx` (default): `ANSXBIN1` (8-byte magic) || encrypted blob. Zero image parsing
    (Pillow is not imported or invoked on the default path) and ~1x payload size instead of ~11x noise PNG.
  * Optional / legacy PNG LSB steganography: readable transparently by `open_from_file()` and creatable
    on demand via `seal_to_file(..., stego_png=True)` or `hide_payload_in_image()`.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import math
import os
from typing import Callable, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

logger = logging.getLogger(__name__)

_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_TO_BIT = bytes.maketrans(bytes(range(256)), bytes(b & 1 for b in range(256)))
_ASCII_TO_BIT = bytes.maketrans(b"01", b"\x00\x01")
_MAX_PAYLOAD = 160 * 1024 * 1024
_MAX_IMAGE_PIXELS = 40_000_000
_MIN_RSA_WRAP = 256
_MAX_RSA_WRAP = 1024
_MLKEM768_CT_LEN = 1088
_PAD_MAGIC = b"ANSP"
_MIN_PAD_BUCKET = 4096
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _pad_plaintext(raw: bytes) -> bytes:
    """
    Bucket-pad plaintext to the next power-of-two size (>= 4 KiB) so the relay and network observers
    cannot fingerprint exact manifest/file sizes. Layout: "ANSP" | real_len(4 BE) | raw | random_pad.
    """
    framed_len = 8 + len(raw)
    bucket = _MIN_PAD_BUCKET
    while bucket < framed_len:
        bucket <<= 1
    pad_len = bucket - framed_len
    return _PAD_MAGIC + len(raw).to_bytes(4, "big") + raw + os.urandom(pad_len)


def _unpad_plaintext(buf: bytes) -> bytes:
    """Unwrap bucket-padded plaintext, remaining backward-compatible with raw unpadded JSON."""
    if len(buf) >= 8 and buf[:4] == _PAD_MAGIC:
        real_len = int.from_bytes(buf[4:8], "big")
        if 8 + real_len > len(buf):
            raise GhostMapError("Corrupted padded payload length.")
        return buf[8:8 + real_len]
    return buf


class GhostMapError(ValueError):
    pass


class GhostMap:
    HEADER = b"ANSX"
    BIN_MAGIC = b"ANSXBIN1"

    # ── bit plumbing (chunked big-int arithmetic: low memory even for multi-MB payloads) ──
    _BIT_CHUNK = 65536

    @classmethod
    def _embed(cls, pixels: bytearray, data: bytes) -> bytearray:
        nbits = len(data) * 8
        if nbits > len(pixels):
            raise GhostMapError(
                f"Carrier image too small: need {nbits} bits, image has {len(pixels)} bits of capacity.")
        out = bytearray(pixels)
        for off in range(0, len(data), cls._BIT_CHUNK):
            chunk = data[off:off + cls._BIT_CHUNK]
            cbits = len(chunk) * 8
            poff = off * 8
            bits = format(int.from_bytes(chunk, "big"), f"0{cbits}b").encode().translate(_ASCII_TO_BIT)
            cover = int.from_bytes(out[poff:poff + cbits], "big")
            ones = int.from_bytes(b"\x01" * cbits, "big")
            merged = (cover & ~ones) | int.from_bytes(bits, "big")
            out[poff:poff + cbits] = merged.to_bytes(cbits, "big")
        return out

    @classmethod
    def _extract(cls, pixels: bytes, nbytes: int) -> bytes:
        nbits = nbytes * 8
        if nbits > len(pixels):
            raise GhostMapError("Image too small to contain the announced payload.")
        if not nbytes:
            return b""
        out = bytearray()
        to_ascii = bytes.maketrans(b"\x00\x01", b"01")
        for off in range(0, nbytes, cls._BIT_CHUNK):
            cbytes = min(cls._BIT_CHUNK, nbytes - off)
            cbits = cbytes * 8
            poff = off * 8
            bitstr = bytes(pixels[poff:poff + cbits]).translate(_TO_BIT)
            out.extend(int(bitstr.translate(to_ascii).decode(), 2).to_bytes(cbytes, "big"))
        return bytes(out)

    @staticmethod
    def required_side(payload_bytes: int, minimum: int = 1200) -> int:
        """Square carrier side (pixels) able to hold `payload_bytes` plus framing/padding overhead."""
        padded = max(_MIN_PAD_BUCKET, 1 << (max(1, payload_bytes + 8) - 1).bit_length())
        bits = (padded + 3072) * 8
        return max(minimum, math.ceil(math.sqrt(bits / 3)) + 8)

    @classmethod
    def make_carrier(cls, path: str, payload_bytes: int) -> str:
        from PIL import Image
        side = cls.required_side(payload_bytes)
        Image.effect_noise((side, side), 12).convert("RGB").save(path, format="PNG")
        return path

    @staticmethod
    def _combine_hybrid_key(rsa_secret: bytes, pq_shared: bytes, transcript: bytes = b"") -> bytes:
        info = b"ANSX Mode3 AES-256-GCM" if not transcript else (
            b"ANSX Mode3 AES-256-GCM|" + hashlib.sha256(transcript).digest()
        )
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"ANSX-PQ-HYBRID-v3",
            info=info,
        ).derive(rsa_secret + pq_shared)

    @staticmethod
    def _combine_pqxdh_key(rsa_secret: bytes, x25519_shared: bytes, pq_shared: bytes, transcript: bytes = b"") -> bytes:
        info = b"ANSX Mode4 AES-256-GCM" if not transcript else (
            b"ANSX Mode4 AES-256-GCM|" + hashlib.sha256(transcript).digest()
        )
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"ANSX-PQXDH-v4",
            info=info,
        ).derive(rsa_secret + x25519_shared + pq_shared)

    # ── shared crypto framing (binary + PNG containers) ──────────────────────
    @classmethod
    def build_blob(
        cls,
        json_payload: str,
        receiver_pub_key_pem: str,
        receiver_pq_pub_b64: str = "",
        receiver_prekey: Optional[dict] = None,
        pad_bucket: bool = True,
    ) -> tuple[bytes, str]:
        """Encrypt `json_payload` into a Mode 4 / Mode 3 / Mode 2 binary blob. Returns `(blob, mode_label)`."""
        if not (receiver_pub_key_pem and receiver_pub_key_pem.strip().startswith("-----BEGIN")):
            raise GhostMapError("A recipient public key is required: refusing to store the key unencrypted.")
        pub = serialization.load_pem_public_key(receiver_pub_key_pem.encode("utf-8"))

        nonce = os.urandom(12)
        raw_plain = json_payload.encode("utf-8")

        if receiver_prekey:
            import engine
            if not engine.pq_available():
                raise GhostMapError("Post-quantum ML-KEM-768 support is not available in libshatter.")
            prekey_id = str(receiver_prekey.get("prekey_id", "")).encode("ascii")
            if not (1 <= len(prekey_id) <= 64):
                raise GhostMapError("Invalid one-time prekey identifier.")
            otpk_x25519_bytes = base64.b64decode(receiver_prekey["x25519_pub"], validate=True)
            otpk_pq_bytes = base64.b64decode(receiver_prekey["pq_pub"], validate=True)
            if len(otpk_x25519_bytes) != 32:
                raise GhostMapError("Invalid X25519 prekey length.")

            eph_x25519_priv = x25519.X25519PrivateKey.generate()
            eph_x25519_pub_bytes = eph_x25519_priv.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            x25519_ss = eph_x25519_priv.exchange(x25519.X25519PublicKey.from_public_bytes(otpk_x25519_bytes))
            if x25519_ss == b"\x00" * 32:
                raise GhostMapError("Weak X25519 shared secret rejected.")

            rsa_secret = os.urandom(32)
            wrapped = pub.encrypt(rsa_secret, _OAEP)
            pq_ct, pq_ss = engine.pq_encaps(otpk_pq_bytes)
            aad = (
                cls.HEADER + b"\x04"
                + len(prekey_id).to_bytes(1, "big") + prekey_id
                + eph_x25519_pub_bytes
                + len(wrapped).to_bytes(2, "big") + wrapped
                + len(pq_ct).to_bytes(2, "big") + pq_ct
            )
            aes_key = cls._combine_pqxdh_key(rsa_secret, x25519_ss, pq_ss, transcript=aad)
            pt = _pad_plaintext(raw_plain) if pad_bucket else raw_plain
            payload = AESGCM(aes_key).encrypt(nonce, pt, aad)
            blob = (
                cls.HEADER + b"\x04" + len(payload).to_bytes(4, "big")
                + len(prekey_id).to_bytes(1, "big") + prekey_id
                + eph_x25519_pub_bytes
                + len(wrapped).to_bytes(2, "big") + wrapped
                + len(pq_ct).to_bytes(2, "big") + pq_ct
                + nonce + payload
            )
            mode_label = "Forward-Secret PQXDH (RSA+X25519+ML-KEM-768+AES-GCM)"
        elif receiver_pq_pub_b64:
            import engine
            if not engine.pq_available():
                raise GhostMapError("Post-quantum ML-KEM-768 support is not available in libshatter.")
            pq_pub = base64.b64decode(receiver_pq_pub_b64, validate=True)
            rsa_secret = os.urandom(32)
            wrapped = pub.encrypt(rsa_secret, _OAEP)
            pq_ct, pq_ss = engine.pq_encaps(pq_pub)
            aad = (
                cls.HEADER + b"\x03"
                + len(wrapped).to_bytes(2, "big") + wrapped
                + len(pq_ct).to_bytes(2, "big") + pq_ct
            )
            aes_key = cls._combine_hybrid_key(rsa_secret, pq_ss, transcript=aad)
            pt = _pad_plaintext(raw_plain) if pad_bucket else raw_plain
            payload = AESGCM(aes_key).encrypt(nonce, pt, aad)
            blob = (cls.HEADER + b"\x03" + len(payload).to_bytes(4, "big")
                    + len(wrapped).to_bytes(2, "big") + wrapped
                    + len(pq_ct).to_bytes(2, "big") + pq_ct + nonce + payload)
            mode_label = "Hybrid RSA+ML-KEM-768+AES-GCM"
        else:
            aes_key = AESGCM.generate_key(bit_length=256)
            payload = AESGCM(aes_key).encrypt(nonce, raw_plain, cls.HEADER)
            wrapped = pub.encrypt(aes_key, _OAEP)
            blob = (cls.HEADER + b"\x02" + len(payload).to_bytes(4, "big")
                    + len(wrapped).to_bytes(2, "big") + wrapped + nonce + payload)
            mode_label = "RSA+AES-GCM"
        return blob, mode_label

    @classmethod
    def parse_blob(
        cls,
        blob: bytes,
        private_key_pem: str,
        pq_private_b64: str = "",
        prekey_resolver: Optional[Callable[[str], Optional[tuple[bytes, bytes]]]] = None,
        prekey_consumer: Optional[Callable[[str], None]] = None,
        exact: bool = False,
    ) -> str:
        """Decrypt and authenticate a Mode 4 / Mode 3 / Mode 2 (or opt-in legacy) binary blob."""
        if len(blob) < 9 or blob[:4] != cls.HEADER:
            raise GhostMapError("Magic header missing — not a valid ANSX package.")
        mode = blob[4]
        plen = int.from_bytes(blob[5:9], "big")
        if plen > _MAX_PAYLOAD:
            raise GhostMapError("Announced payload is implausibly large.")

        if mode == 4:
            if not (private_key_pem and prekey_resolver):
                raise GhostMapError("This forward-secret package requires your unlocked identity and one-time prekey.")
            if len(blob) < 10:
                raise GhostMapError("Truncated forward-secret package header.")
            id_len = blob[9]
            if not (1 <= id_len <= 64):
                raise GhostMapError("Invalid prekey ID length in forward-secret package.")
            off_rsa_len = 10 + id_len + 32
            if len(blob) < off_rsa_len + 2:
                raise GhostMapError("Truncated forward-secret package header.")
            try:
                prekey_id = blob[10:10 + id_len].decode("ascii", errors="strict")
            except UnicodeDecodeError as exc:
                raise GhostMapError("Invalid prekey ID encoding in forward-secret package.") from exc
            eph_x25519_pub = blob[10 + id_len:off_rsa_len]
            klen = int.from_bytes(blob[off_rsa_len:off_rsa_len + 2], "big")
            if not (_MIN_RSA_WRAP <= klen <= _MAX_RSA_WRAP):
                raise GhostMapError("Invalid RSA wrapped-key length in ghost map.")
            off_pq_len = off_rsa_len + 2 + klen
            if len(blob) < off_pq_len + 2:
                raise GhostMapError("Truncated forward-secret package header.")
            pq_len = int.from_bytes(blob[off_pq_len:off_pq_len + 2], "big")
            if pq_len != _MLKEM768_CT_LEN:
                raise GhostMapError("Invalid post-quantum ciphertext length in ghost map.")
            total = off_pq_len + 2 + pq_len + 12 + plen
            if len(blob) < total or (exact and len(blob) != total):
                raise GhostMapError("Truncated or trailing data in forward-secret package payload.")
            key_block = blob[off_rsa_len + 2:off_pq_len]
            pq_ct = blob[off_pq_len + 2:off_pq_len + 2 + pq_len]
            nonce = blob[off_pq_len + 2 + pq_len:off_pq_len + 2 + pq_len + 12]
            payload = blob[off_pq_len + 2 + pq_len + 12:total]

            priv = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
            try:
                rsa_secret = priv.decrypt(key_block, _OAEP)
            except ValueError as exc:
                raise GhostMapError("This ghost map was not encrypted for your identity.") from exc

            otpk = prekey_resolver(prekey_id)
            if not otpk:
                raise GhostMapError(
                    "One-time forward-secret prekey not found (already consumed or opened on another device)."
                )
            otpk_x25519_priv, otpk_pq_priv = otpk
            try:
                x25519_ss = x25519.X25519PrivateKey.from_private_bytes(otpk_x25519_priv).exchange(
                    x25519.X25519PublicKey.from_public_bytes(eph_x25519_pub)
                )
                if x25519_ss == b"\x00" * 32:
                    raise ValueError("Weak X25519 shared secret")
            except Exception as exc:
                raise GhostMapError("Forward-secret X25519 key agreement failed.") from exc
            import engine
            try:
                pq_ss = engine.pq_decaps(otpk_pq_priv, pq_ct)
            except Exception as exc:
                raise GhostMapError("Forward-secret ML-KEM-768 decapsulation failed.") from exc

            pid_bytes = prekey_id.encode("ascii")
            aad = (
                cls.HEADER + b"\x04"
                + len(pid_bytes).to_bytes(1, "big") + pid_bytes
                + eph_x25519_pub
                + len(key_block).to_bytes(2, "big") + key_block
                + len(pq_ct).to_bytes(2, "big") + pq_ct
            )
            aes_key = cls._combine_pqxdh_key(rsa_secret, x25519_ss, pq_ss, transcript=aad)
            try:
                pt = AESGCM(aes_key).decrypt(nonce, payload, aad)
            except Exception as exc:
                raise GhostMapError("Ghost map failed authentication (corrupted or tampered).") from exc
            # Consume (permanently delete) the one-time prekey ONLY after AEAD authentication succeeds.
            if prekey_consumer:
                prekey_consumer(prekey_id)
            return _unpad_plaintext(pt).decode("utf-8")

        if mode == 3:
            if not (private_key_pem and pq_private_b64):
                raise GhostMapError("This post-quantum package requires your unlocked RSA and ML-KEM-768 keys.")
            if len(blob) < 11:
                raise GhostMapError("Truncated post-quantum package header.")
            klen = int.from_bytes(blob[9:11], "big")
            if not (_MIN_RSA_WRAP <= klen <= _MAX_RSA_WRAP):
                raise GhostMapError("Invalid RSA wrapped-key length in ghost map.")
            if len(blob) < 11 + klen + 2:
                raise GhostMapError("Truncated post-quantum package header.")
            pq_len = int.from_bytes(blob[11 + klen:11 + klen + 2], "big")
            if pq_len != _MLKEM768_CT_LEN:
                raise GhostMapError("Invalid post-quantum ciphertext length in ghost map.")
            total = 11 + klen + 2 + pq_len + 12 + plen
            if len(blob) < total or (exact and len(blob) != total):
                raise GhostMapError("Truncated or trailing data in post-quantum package payload.")
            key_block = blob[11:11 + klen]
            pq_ct = blob[11 + klen + 2:11 + klen + 2 + pq_len]
            nonce = blob[11 + klen + 2 + pq_len:11 + klen + 2 + pq_len + 12]
            payload = blob[11 + klen + 2 + pq_len + 12:total]
            priv = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
            try:
                rsa_secret = priv.decrypt(key_block, _OAEP)
            except ValueError as exc:
                raise GhostMapError("This ghost map was not encrypted for your identity.") from exc
            import engine
            try:
                pq_ss = engine.pq_decaps(base64.b64decode(pq_private_b64, validate=True), pq_ct)
            except Exception as exc:
                raise GhostMapError("Post-quantum decapsulation failed.") from exc
            aad = (
                cls.HEADER + b"\x03"
                + len(key_block).to_bytes(2, "big") + key_block
                + len(pq_ct).to_bytes(2, "big") + pq_ct
            )
            aes_key = cls._combine_hybrid_key(rsa_secret, pq_ss, transcript=aad)
            try:
                pt = AESGCM(aes_key).decrypt(nonce, payload, aad)
            except Exception:
                # Backward compatibility for local Mode 3 packages encrypted before length-prefixed transcript binding
                legacy_aad = cls.HEADER + b"\x03" + key_block + pq_ct
                legacy_key = cls._combine_hybrid_key(rsa_secret, pq_ss)
                try:
                    pt = AESGCM(legacy_key).decrypt(nonce, payload, legacy_aad)
                except Exception as exc:
                    raise GhostMapError("Ghost map failed authentication (corrupted or tampered).") from exc
            return _unpad_plaintext(pt).decode("utf-8")

        if mode == 2:
            if len(blob) < 11:
                raise GhostMapError("Truncated package header.")
            klen = int.from_bytes(blob[9:11], "big")
            if not (_MIN_RSA_WRAP <= klen <= _MAX_RSA_WRAP):
                raise GhostMapError("Invalid RSA wrapped-key length in ghost map.")
            off = 11
        elif mode == 1:
            if os.environ.get("ANSX_ALLOW_LEGACY_MODE1") != "1":
                raise GhostMapError("Legacy unauthenticated-header (mode 1) ghost maps are disabled for security.")
            klen, off = 512, 9
        elif mode == 0:
            if os.environ.get("ANSX_ALLOW_LEGACY_MODE0") != "1":
                raise GhostMapError("Legacy unencrypted (mode 0) ghost maps are disabled for security.")
            klen, off = 32, 9
            logger.warning("Reading a legacy MODE 0 ghost map: its key is stored unencrypted in the package.")
        else:
            raise GhostMapError(f"Unknown ghost-map mode {mode}.")

        total = off + klen + 12 + plen
        if len(blob) < total or (exact and len(blob) != total):
            raise GhostMapError("Truncated or trailing data in package payload.")
        key_block = blob[off:off + klen]
        nonce = blob[off + klen:off + klen + 12]
        payload = blob[off + klen + 12:total]

        if mode == 0:
            aes_key, aad = key_block, None
        else:
            if not private_key_pem:
                raise GhostMapError("Private key is locked. Log in with your NFC card first.")
            priv = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
            try:
                aes_key = priv.decrypt(key_block, _OAEP)
            except ValueError as exc:
                raise GhostMapError("This ghost map was not encrypted for your identity.") from exc
            aad = cls.HEADER if mode == 2 else None
        try:
            return AESGCM(aes_key).decrypt(nonce, payload, aad).decode("utf-8")
        except Exception as exc:
            raise GhostMapError("Ghost map failed authentication (corrupted or tampered).") from exc

    # ── primary compact binary `.ansx` API (zero Pillow on default path) ─────
    @classmethod
    def seal_to_file(
        cls,
        json_payload: str,
        receiver_pub_key_pem: str,
        output_path: str,
        receiver_pq_pub_b64: str = "",
        receiver_prekey: Optional[dict] = None,
        pad_bucket: bool = True,
        stego_png: bool = False,
        carrier_img_path: str = "",
    ) -> str:
        """
        Seal `json_payload` to `output_path`.
        Default (`stego_png=False`): compact binary `.ansx` (`ANSXBIN1` || encrypted blob), 0600 perms,
        no Pillow image encoding/decoding overhead (~1x size instead of ~11x noise PNG).
        Optional (`stego_png=True`): embeds the same encrypted blob into an LSB PNG carrier image.
        """
        if stego_png:
            temp_carrier = ""
            try:
                if not carrier_img_path:
                    temp_carrier = os.path.join(
                        os.path.dirname(output_path) or ".",
                        f"carrier_{os.urandom(4).hex()}.png",
                    )
                    cls.make_carrier(temp_carrier, len(json_payload) + (4096 if (receiver_prekey or receiver_pq_pub_b64) else 64))
                    carrier_img_path = temp_carrier
                cls.hide_payload_in_image(
                    json_payload, receiver_pub_key_pem, carrier_img_path, output_path,
                    receiver_pq_pub_b64=receiver_pq_pub_b64, receiver_prekey=receiver_prekey,
                    pad_bucket=pad_bucket,
                )
            finally:
                if temp_carrier and os.path.exists(temp_carrier):
                    try:
                        os.remove(temp_carrier)
                    except OSError:
                        pass
            return output_path

        blob, mode_label = cls.build_blob(
            json_payload, receiver_pub_key_pem,
            receiver_pq_pub_b64=receiver_pq_pub_b64,
            receiver_prekey=receiver_prekey,
            pad_bucket=pad_bucket,
        )
        os.makedirs(os.path.dirname(output_path) or ".", mode=0o700, exist_ok=True)
        tmp_path = f"{output_path}.tmp.{os.urandom(4).hex()}"
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(cls.BIN_MAGIC)
                f.write(blob)
            os.replace(tmp_path, output_path)
        finally:
            if os.path.lexists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        logger.info("Sealed binary package (%s, %d bytes) -> %s",
                    mode_label, len(cls.BIN_MAGIC) + len(blob), output_path)
        return output_path

    @classmethod
    def open_from_file(
        cls,
        private_key_pem: str,
        package_path: str,
        pq_private_b64: str = "",
        prekey_resolver: Optional[Callable[[str], Optional[tuple[bytes, bytes]]]] = None,
        prekey_consumer: Optional[Callable[[str], None]] = None,
    ) -> str:
        """
        Auto-detect and decrypt a package file:
          * `ANSXBIN1` header -> compact binary `.ansx` (zero Pillow / image parser exposure).
          * PNG magic header  -> legacy / optional PNG LSB steganography container.
        """
        with open(package_path, "rb") as f:
            magic = f.read(8)
            if magic == cls.BIN_MAGIC:
                size = os.fstat(f.fileno()).st_size
                if size > _MAX_PAYLOAD + 65536:
                    raise GhostMapError("Package file is implausibly large.")
                blob = f.read(_MAX_PAYLOAD + 65536)
                return cls.parse_blob(
                    blob, private_key_pem,
                    pq_private_b64=pq_private_b64,
                    prekey_resolver=prekey_resolver,
                    prekey_consumer=prekey_consumer,
                    exact=True,
                )
        if magic == _PNG_MAGIC:
            return cls.extract_payload_from_image(
                private_key_pem, package_path,
                pq_private_b64=pq_private_b64,
                prekey_resolver=prekey_resolver,
                prekey_consumer=prekey_consumer,
            )
        raise GhostMapError("Unrecognized package format — not a valid .ansx or PNG Ghost Map package.")

    # ── legacy / optional PNG steganography container ────────────────────────
    @classmethod
    def hide_payload_in_image(cls, json_payload: str, receiver_pub_key_pem: str,
                              carrier_img_path: str, output_img_path: str,
                              receiver_pq_pub_b64: str = "",
                              receiver_prekey: Optional[dict] = None,
                              pad_bucket: bool = True) -> None:
        from PIL import Image
        blob, mode_label = cls.build_blob(
            json_payload, receiver_pub_key_pem,
            receiver_pq_pub_b64=receiver_pq_pub_b64,
            receiver_prekey=receiver_prekey,
            pad_bucket=pad_bucket,
        )
        raw_img = Image.open(carrier_img_path)
        w, h = raw_img.size
        if w * h > _MAX_IMAGE_PIXELS:
            raise GhostMapError("Carrier image dimensions are too large.")
        img = raw_img.convert("RGB")
        pixels = cls._embed(bytearray(img.tobytes()), blob)
        Image.frombytes("RGB", img.size, bytes(pixels)).save(output_img_path, format="PNG")
        if os.name == "posix":
            try:
                os.chmod(output_img_path, 0o600)
            except OSError:
                pass
        logger.info("Ghost Map forged (%s, %d bytes) -> %s", mode_label, len(blob), output_img_path)

    @classmethod
    def extract_payload_from_image(
        cls,
        private_key_pem: str,
        courier_img_path: str,
        pq_private_b64: str = "",
        prekey_resolver: Optional[Callable[[str], Optional[tuple[bytes, bytes]]]] = None,
        prekey_consumer: Optional[Callable[[str], None]] = None,
    ) -> str:
        from PIL import Image
        raw_img = Image.open(courier_img_path)
        w, h = raw_img.size
        if w * h > _MAX_IMAGE_PIXELS:
            raise GhostMapError("Carrier image dimensions are too large.")
        img = raw_img.convert("RGB")
        pixels = img.tobytes()

        head = cls._extract(pixels, 9)
        if head[:4] != cls.HEADER:
            raise GhostMapError("Magic header missing — not a Ghost Map image.")
        mode = head[4]
        plen = int.from_bytes(head[5:9], "big")
        if plen > _MAX_PAYLOAD:
            raise GhostMapError("Announced payload is implausibly large.")

        if mode == 4:
            id_len = cls._extract(pixels, 10)[9]
            if not (1 <= id_len <= 64):
                raise GhostMapError("Invalid prekey ID length in forward-secret package.")
            off_rsa_len = 10 + id_len + 32
            prefix = cls._extract(pixels, off_rsa_len + 2)
            klen = int.from_bytes(prefix[off_rsa_len:off_rsa_len + 2], "big")
            if not (_MIN_RSA_WRAP <= klen <= _MAX_RSA_WRAP):
                raise GhostMapError("Invalid RSA wrapped-key length in ghost map.")
            off_pq_len = off_rsa_len + 2 + klen
            pq_head = cls._extract(pixels, off_pq_len + 2)
            pq_len = int.from_bytes(pq_head[off_pq_len:off_pq_len + 2], "big")
            if pq_len != _MLKEM768_CT_LEN:
                raise GhostMapError("Invalid post-quantum ciphertext length in ghost map.")
            total = off_pq_len + 2 + pq_len + 12 + plen
        elif mode == 3:
            klen = int.from_bytes(cls._extract(pixels, 11)[9:11], "big")
            if not (_MIN_RSA_WRAP <= klen <= _MAX_RSA_WRAP):
                raise GhostMapError("Invalid RSA wrapped-key length in ghost map.")
            pq_head = cls._extract(pixels, 11 + klen + 2)
            pq_len = int.from_bytes(pq_head[11 + klen:11 + klen + 2], "big")
            if pq_len != _MLKEM768_CT_LEN:
                raise GhostMapError("Invalid post-quantum ciphertext length in ghost map.")
            total = 11 + klen + 2 + pq_len + 12 + plen
        elif mode == 2:
            klen = int.from_bytes(cls._extract(pixels, 11)[9:11], "big")
            if not (_MIN_RSA_WRAP <= klen <= _MAX_RSA_WRAP):
                raise GhostMapError("Invalid RSA wrapped-key length in ghost map.")
            total = 11 + klen + 12 + plen
        elif mode == 1:
            if os.environ.get("ANSX_ALLOW_LEGACY_MODE1") != "1":
                raise GhostMapError("Legacy unauthenticated-header (mode 1) ghost maps are disabled for security.")
            total = 9 + 512 + 12 + plen
        elif mode == 0:
            if os.environ.get("ANSX_ALLOW_LEGACY_MODE0") != "1":
                raise GhostMapError("Legacy unencrypted (mode 0) ghost maps are disabled for security.")
            total = 9 + 32 + 12 + plen
        else:
            raise GhostMapError(f"Unknown ghost-map mode {mode}.")

        body = cls._extract(pixels, total)
        return cls.parse_blob(
            body, private_key_pem,
            pq_private_b64=pq_private_b64,
            prekey_resolver=prekey_resolver,
            prekey_consumer=prekey_consumer,
        )
