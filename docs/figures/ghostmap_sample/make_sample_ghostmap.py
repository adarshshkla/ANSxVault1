"""
make_sample_ghostmap.py — Generate a sample Ghost Map PNG using dummy data only.

Outputs:
  - ghostmap_full.png: Full-resolution Ghost Map image with real steganographic payload.
  - fig_5_10_ghostmap_sample.png: Downscaled copy (800x800) for document reporting (display only).
  - fig_5_10_ghostmap_zoom.png: 10x magnified crop of a pixel region showing noise texture.

Rules & Security:
  - Uses only in-memory throwaway keys and synthetic dummy manifest.
  - Never touches user keys, ~/.ansx_vault/, NFC hardware, or cloud storage.
  - Calls real GhostMap methods from ghost_map.py.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import sys
from pathlib import Path

# Ensure repository root is on sys.path so project modules can be imported
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from PIL import Image
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ghost_map import GhostMap


def main():
    out_dir = Path(__file__).resolve().parent
    out_dir.mkdir(parents=True, exist_ok=True)

    carrier_path = out_dir / "temp_carrier.png"
    full_path = out_dir / "ghostmap_full.png"
    sample_path = out_dir / "fig_5_10_ghostmap_sample.png"
    zoom_path = out_dir / "fig_5_10_ghostmap_zoom.png"

    print("=" * 60)
    print("ANSxVault — Sample Ghost Map Generation")
    print("=" * 60)

    # 1. Generate throwaway RSA-4096 key pair in memory
    print("[1/5] Generating throwaway RSA-4096 key pair in memory...")
    priv_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    priv_pem = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    # 2. Build dummy manifest (conforming to courier.py format v2)
    print("[2/5] Constructing synthetic dummy manifest...")
    dummy_manifest = {
        "version": 2,
        "original_file": "sample.txt",
        "ephemeral_key": hashlib.sha256(b"ansx_dummy_ephemeral_key").hexdigest(),
        "shard_count": 12,
        "shard_sha256": {
            str(i): hashlib.sha256(f"dummy_shard_payload_{i}".encode()).hexdigest()
            for i in range(1, 13)
        },
        "cloud_urls": {
            str(i): f"https://s3.eu-west-1.amazonaws.com/ansx-vault-demo/shards/dummy_vault_id/s{i+1:02d}.bin"
            for i in range(11)
        },
        "cloud_refs": {
            str(i): {"target": f"target_{(i % 3) + 1}", "key": f"ansx/dummy_vault_id/s{i+1:02d}.bin"}
            for i in range(11)
        },
        "shard_payload": {
            "fragment_12.ansx": base64.b64encode(
                b"ANSX\x02\x0b\x08\x0c" + b"\x00" * 32 + b"DUMMY_INLINE_FRAGMENT_12_DATA"
            ).decode("ascii")
        },
    }
    payload_json = json.dumps(dummy_manifest, separators=(",", ":"))
    payload_bytes_len = len(payload_json.encode("utf-8"))
    print(f"      Dummy manifest serialized length: {payload_bytes_len} bytes")

    # 3. Use GhostMap.make_carrier and GhostMap.hide_payload_in_image
    print("[3/5] Generating carrier noise image and embedding payload...")
    GhostMap.make_carrier(str(carrier_path), payload_bytes_len + 64)
    GhostMap.hide_payload_in_image(payload_json, pub_pem, str(carrier_path), str(full_path))

    # Clean up temporary carrier image
    if carrier_path.exists():
        carrier_path.unlink()

    # 4. Create downscaled and zoomed versions
    print("[4/5] Creating downscaled and magnified crop outputs...")
    with Image.open(full_path) as full_img:
        width, height = full_img.size
        full_size_bytes = full_path.stat().st_size

        # Downscaled 800x800 for report embedding
        downscaled = full_img.resize((800, 800), Image.Resampling.LANCZOS)
        downscaled.save(sample_path, format="PNG")
        sample_size_bytes = sample_path.stat().st_size

        # 10x zoomed crop (60x60 cropped area from center -> 600x600 via Nearest Neighbor)
        cx, cy = width // 2, height // 2
        crop_box = (cx - 30, cy - 30, cx + 30, cy + 30)
        zoom_crop = full_img.crop(crop_box).resize((600, 600), Image.Resampling.NEAREST)
        zoom_crop.save(zoom_path, format="PNG")
        zoom_size_bytes = zoom_path.stat().st_size

    # Calculate capacity metrics
    # Mode 2 header overhead: 4 (magic) + 1 (mode) + 4 (plen) + 2 (klen) + 512 (rsa) + 12 (nonce) + 16 (gcm tag) = 551 bytes
    # Total blob = 551 + payload_bytes_len
    total_blob_bytes = 4 + 1 + 4 + 2 + 512 + 12 + payload_bytes_len + 16
    bits_used = total_blob_bytes * 8
    pixels_used = math.ceil(bits_used / 3)
    total_pixels = width * height
    capacity_pct = (pixels_used / total_pixels) * 100.0

    # 5. Verification step: extract payload from ghostmap_full.png
    print("[5/5] Verifying extraction with GhostMap.extract_payload_from_image...")
    extracted_json = GhostMap.extract_payload_from_image(priv_pem, str(full_path))
    extracted_manifest = json.loads(extracted_json)

    if extracted_manifest == dummy_manifest:
        verification_status = "PASS"
    else:
        verification_status = "FAIL"

    print("\n" + "=" * 60)
    print(f"VERIFICATION RESULT: {verification_status}")
    print("=" * 60)
    print(f"Full image:      {full_path.name} ({width}x{height} px, {full_size_bytes:,} bytes)")
    print(f"Report image:    {sample_path.name} (800x800 px, {sample_size_bytes:,} bytes)")
    print(f"Zoomed image:    {zoom_path.name} (600x600 px, {zoom_size_bytes:,} bytes)")
    print(f"Pixels used:     {pixels_used:,} of {total_pixels:,} ({capacity_pct:.2f}% capacity)")
    print("=" * 60)

    return 0 if verification_status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
