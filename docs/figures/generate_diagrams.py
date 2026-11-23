"""
generate_diagrams.py — Generates publication-quality system design diagrams.
Exports each figure as:
  - 300 DPI PNG (docs/figures/fig_*.png)
  - Editable SVG (docs/figures/fig_*.svg)
  - Editable Mermaid source (docs/figures/fig_*.mmd)

Adheres strictly to report guidelines:
  - White background, dark-gray lines, single academic accent color (#1f77b4)
  - Arial font, 9-11 pt inside boxes, max width 6.0 inches
  - No internal figure title (captions belong in Word)
  - Terms: shard, manifest, Ghost Map, relay
"""
from __future__ import annotations

from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle, Circle, FancyArrowPatch, PathPatch
from matplotlib.path import Path as MPath

# Global Styling
plt.rcParams["font.sans-serif"] = ["Arial", "DejaVu Sans", "Helvetica"]
plt.rcParams["font.family"] = "sans-serif"
plt.rcParams["font.size"] = 10

ACCENT = "#1f77b4"        # Single accent color (academic blue)
ACCENT_LIGHT = "#e8f1f8"  # Subtle tinted fill for accent boxes
DARK = "#222222"          # Primary lines & text
MUTED = "#555555"         # Secondary text
BOX_BG = "#fbfbfb"        # Default box fill
WHITE = "#ffffff"
BORDER = "#333333"

FIG_DIR = Path(__file__).resolve().parent
FIG_DIR.mkdir(parents=True, exist_ok=True)


def save_fig(fig, base_name: str):
    png_path = FIG_DIR / f"{base_name}.png"
    svg_path = FIG_DIR / f"{base_name}.svg"
    fig.savefig(png_path, dpi=300, facecolor=WHITE, bbox_inches="tight", pad_inches=0.1)
    fig.savefig(svg_path, facecolor=WHITE, bbox_inches="tight", pad_inches=0.1)
    plt.close(fig)
    print(f"Saved: {png_path.name} & {svg_path.name}")


def draw_box(ax, x, y, w, h, text, role="default", fontsize=9.5, fontweight="normal",
             ha="center", va="center", dashed=False):
    """Utility to draw standard styled boxes."""
    if role == "accent":
        fc, ec, tc = ACCENT_LIGHT, ACCENT, DARK
    elif role == "highlight":
        fc, ec, tc = ACCENT, ACCENT, WHITE
    elif role == "dashed":
        fc, ec, tc = "#fafafa", MUTED, DARK
    elif role == "container":
        fc, ec, tc = "#fdfdfd", "#888888", DARK
    else:
        fc, ec, tc = BOX_BG, BORDER, DARK

    ls = "--" if dashed or role == "dashed" else "-"
    lw = 1.0 if role != "highlight" else 1.2
    box = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.015,rounding_size=0.02",
                         facecolor=fc, edgecolor=ec, linestyle=ls, linewidth=lw, zorder=2)
    ax.add_patch(box)
    
    if text:
        tx = x + w/2 if ha == "center" else (x + 0.02 if ha == "left" else x + w - 0.02)
        ty = y + h/2 if va == "center" else (y + h - 0.02 if va == "top" else y + 0.02)
        ax.text(tx, ty, text, ha=ha, va=va, fontsize=fontsize,
                fontweight=fontweight, color=tc, zorder=3)
    return box


def draw_arrow(ax, x1, y1, x2, y2, label="", label_pos=0.5, label_offset=(0, 0.02),
               role="default", style="->", connectionstyle="arc3,rad=0", lw=1.2, dashed=False, color=None):
    """Draw a clean vector arrow."""
    c = color if color is not None else (ACCENT if role == "accent" else DARK)
    ls = "--" if dashed else "-"
    arrow = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style,
                            mutation_scale=11, color=c, linewidth=lw, linestyle=ls,
                            connectionstyle=connectionstyle, zorder=4)
    ax.add_patch(arrow)
    if label:
        lx = x1 + (x2 - x1) * label_pos + label_offset[0]
        ly = y1 + (y2 - y1) * label_pos + label_offset[1]
        ax.text(lx, ly, label, ha="center", va="center", fontsize=8.5,
                color=c, backgroundcolor=WHITE, zorder=5)


# ==============================================================================
# Fig 4.1: Overall System Architecture
# ==============================================================================
def make_fig_4_1():
    fig, ax = plt.subplots(figsize=(6.0, 7.4), dpi=300)
    fig.patch.set_facecolor(WHITE)
    ax.set_facecolor(WHITE)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # 1. SENDER NODE (Top Left)
    draw_box(ax, 0.03, 0.58, 0.44, 0.39, "", role="container")
    ax.text(0.05, 0.945, "SENDER CLIENT (PyQt6 / Native Engine)", fontweight="bold", fontsize=9, color=DARK)
    
    draw_box(ax, 0.05, 0.86, 0.40, 0.065, "PyQt6 GUI & AppController\n(ui/pages/send.py, vault.py)", fontsize=8)
    draw_box(ax, 0.05, 0.77, 0.40, 0.07, "Vault Service (vault_service.py)\n- protect() & rewrap_for()", role="accent", fontsize=8, fontweight="bold")
    draw_box(ax, 0.05, 0.69, 0.19, 0.065, "Shatter Engine\n(C++17 RS(12,8))", fontsize=7.5)
    draw_box(ax, 0.26, 0.69, 0.19, 0.065, "Cloud Dispatcher\n(boto3 multi-S3)", fontsize=7.5)
    draw_box(ax, 0.05, 0.60, 0.19, 0.065, "Manifest Builder\n(courier.py)", fontsize=7.5)
    draw_box(ax, 0.26, 0.60, 0.19, 0.065, "Ghost Map Embed\n(ghost_map.py)", fontsize=7.5)

    # Sender NFC Reader Hardware
    draw_box(ax, 0.03, 0.46, 0.44, 0.08, "Hardware NFC Reader (nfc_serial.py)\nArduino Uno + PN532 (I2C) + MIFARE Classic 1K", role="dashed", fontsize=8)
    draw_arrow(ax, 0.25, 0.58, 0.25, 0.54, label="USB Serial (115200 baud)", label_offset=(0, 0), role="default", lw=1.0)

    # 2. RECEIVER NODE (Bottom Left)
    draw_box(ax, 0.03, 0.03, 0.44, 0.38, "", role="container")
    ax.text(0.05, 0.385, "RECEIVER CLIENT (PyQt6 / Native Engine)", fontweight="bold", fontsize=9, color=DARK)
    draw_box(ax, 0.05, 0.30, 0.40, 0.065, "PyQt6 GUI & SyncPoller\n(ui/pages/inbox.py)", fontsize=8)
    draw_box(ax, 0.05, 0.21, 0.40, 0.07, "Vault Service (vault_service.py)\n- reconstruct() & check_sender()", role="accent", fontsize=8, fontweight="bold")
    draw_box(ax, 0.05, 0.13, 0.19, 0.065, "Unshatter Engine\n(C++17 RS Invert)", fontsize=7.5)
    draw_box(ax, 0.26, 0.13, 0.19, 0.065, "Shard Retriever\n(HTTPS fetch)", fontsize=7.5)
    draw_box(ax, 0.05, 0.05, 0.40, 0.065, "Ghost Map LSB Extractor (ghost_map.py)", fontsize=8)

    # 3. FASTAPI RELAY SERVER (Top Right)
    draw_box(ax, 0.54, 0.64, 0.43, 0.33, "", role="container")
    ax.text(0.56, 0.945, "RELAY SERVER (relay/server.py)", fontweight="bold", fontsize=9, color=DARK)
    draw_box(ax, 0.56, 0.85, 0.39, 0.07, "Public Identity Directory\n(Username -> RSA Public Key + Pin)", fontsize=8)
    draw_box(ax, 0.56, 0.74, 0.39, 0.09, "Store-and-Forward Mailbox\n- Signed HTTPS (RSA-PSS SHA-256)\n- 256 KB Resumable Chunks (7d TTL)", role="accent", fontsize=8)
    draw_box(ax, 0.56, 0.66, 0.39, 0.06, "Ephemeral SQLite WAL (relay.db)", fontsize=7.5)
    ax.text(0.735, 0.615, "Note: Relay holds only encrypted\nmanifest in the Ghost Map (zero plaintext)",
            fontsize=7, color=MUTED, ha="center", style="italic")

    # 4. MULTI-CLOUD STORAGE TARGETS (Middle Right)
    draw_box(ax, 0.54, 0.35, 0.43, 0.22, "", role="container")
    ax.text(0.56, 0.545, "MULTI-CLOUD STORAGE TARGETS", fontweight="bold", fontsize=9, color=DARK)
    draw_box(ax, 0.56, 0.47, 0.39, 0.055, "AWS S3 (eu-west-1): 4 Shards", fontsize=7.5)
    draw_box(ax, 0.56, 0.40, 0.39, 0.055, "Cloudflare R2 (auto): 4 Shards", fontsize=7.5)
    draw_box(ax, 0.56, 0.33, 0.39, 0.055, "Backblaze B2 (us-west): 3 Shards", fontsize=7.5)
    ax.text(0.735, 0.295, "Note: Cloud holds ciphertext shards only;\n11 shards in cloud, 1 shard inline in manifest",
            fontsize=7, color=MUTED, ha="center", style="italic")

    # 5. OPTIONAL SMART CONTRACTS (Bottom Right - DASHED)
    draw_box(ax, 0.54, 0.03, 0.43, 0.23, "", role="dashed")
    ax.text(0.56, 0.235, "OPTIONAL: SMART CONTRACTS", fontweight="bold", fontsize=8.5, color=MUTED)
    ax.text(0.56, 0.21, "(Polygon Amoy Testnet · Off by Default)", fontsize=7.5, color=MUTED, style="italic")
    draw_box(ax, 0.56, 0.12, 0.39, 0.07, "ANSXRegistry.sol\nOn-chain profile registry (pubkey, IP)", fontsize=7.5, dashed=True)
    draw_box(ax, 0.56, 0.04, 0.39, 0.065, "SessionBroker.sol\nOn-chain session offer signaling", fontsize=7.5, dashed=True)

    # 6. CONNECTING ARROWS (THREE DATA CHANNELS)
    # Channel 1: Relay Channel (Ghost Map)
    draw_arrow(ax, 0.47, 0.80, 0.54, 0.80, label="Channel 1: Ghost Map\n(256 KB Chunks)", label_pos=0.5, label_offset=(0, 0.03), role="accent", lw=1.4)
    draw_arrow(ax, 0.54, 0.74, 0.47, 0.32, label="Range Download", label_pos=0.6, label_offset=(0.04, 0), role="accent", lw=1.2, connectionstyle="arc3,rad=-0.15")

    # Channel 2: Cloud Shards Channel
    draw_arrow(ax, 0.45, 0.69, 0.54, 0.45, label="Channel 2: 11 Shards Upload\n(Concurrent S3)", label_pos=0.5, label_offset=(0.02, 0.03), role="default", lw=1.3)
    draw_arrow(ax, 0.54, 0.38, 0.45, 0.16, label="Presigned GET (7d)", label_pos=0.5, label_offset=(0.02, -0.03), role="default", lw=1.2)

    # Channel 3: Local Hardware / On-chain
    draw_arrow(ax, 0.47, 0.08, 0.54, 0.08, label="Optional Signpost", label_pos=0.5, label_offset=(0, 0.02), role="default", style="<->", dashed=True, lw=1.0)

    save_fig(fig, "fig_4_1_architecture")


# ==============================================================================
# Fig 4.2: Shatter Engine Processing Pipeline
# ==============================================================================
def make_fig_4_2():
    fig, ax = plt.subplots(figsize=(6.0, 7.8), dpi=300)
    fig.patch.set_facecolor(WHITE)
    ax.set_facecolor(WHITE)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    y = 0.94
    step_w, step_h = 0.88, 0.068
    x_center = 0.06

    steps = [
        ("Step 1: Input File & Compression",
         "Raw Input File  -->  zlib Compress (compressBound / compress)\nPlaintext = raw_len (8 B big-endian) || zlib_compressed_bytes",
         "default"),
        ("Step 2: Hardware-Rooted Key Derivation (HKDF-SHA256)",
         "Salt (32 B random) + Ephemeral Key (C1)  -->  HKDF-Extract & Expand\n- AES-256-GCM Key (32 B)  |  GF(2^8) Primitive Polynomial (1 of 16)\n- 12 Evaluation Coordinates (Fisher-Yates shuffle over {1..255})",
         "accent"),
        ("Step 3: Authenticated Encryption (AES-256-GCM)",
         "Nonce (12 B random) + Ciphertext + Tag (16 B)\nAAD = 'ANSX' || ver(2) || K(8) || N(12) || salt(32 B) || blob_len(8 B)",
         "default"),
        ("Step 4: Block Alignment & Zero-Padding",
         "Ciphertext blob padded with zeros to exact multiple of K = 8 bytes\nSplits into M chunks of K = 8 coefficients each",
         "default"),
        ("Step 5: Reed-Solomon Vandermonde Encoding over GF(2^8)",
         "Encoding Matrix V [12 x 8] where V[n][k] = (x_n)^k\nMultiplies 8 data bytes  -->  Generates 12 encoded shard bytes per chunk",
         "accent"),
        ("Step 6: Self-Describing Shard Serialization (52-Byte Header)",
         "Magic 'ANSX'(4) | Ver(1) | Shard Idx(1) | K(1) | N(1) | Salt(32) | Len(8) | CRC32(4)\nFollowed by ceil(blob_len / K) shard payload bytes",
         "default"),
        ("Step 7: 12 Shard Files Output (.ansx)",
         "fragment_1.ansx  ...  fragment_12.ansx  (in mode 0700 temporary workdir)\nAny 8 of 12 shards reconstruct original file (4 erasures tolerated)",
         "highlight")
    ]

    for i, (title, desc, role) in enumerate(steps):
        # Header bar
        header_h = 0.024
        draw_box(ax, x_center, y, step_w, step_h + header_h, "", role="container")
        
        # Title band
        bar_fc = ACCENT if role in ("accent", "highlight") else "#eeeeee"
        bar_tc = WHITE if role in ("accent", "highlight") else DARK
        ax.fill_between([x_center, x_center + step_w], [y + step_h, y + step_h],
                        [y + step_h + header_h, y + step_h + header_h], color=bar_fc)
        ax.text(x_center + 0.02, y + step_h + 0.005, title, fontsize=8.5, fontweight="bold", color=bar_tc)
        
        # Body text
        ax.text(x_center + 0.02, y + step_h * 0.45, desc, fontsize=7.5, color=DARK, va="center")
        
        if i < len(steps) - 1:
            draw_arrow(ax, 0.5, y, 0.5, y - 0.038, role="accent" if role == "accent" else "default", lw=1.2)
            
        y -= (step_h + header_h + 0.040)

    save_fig(fig, "fig_4_2_shatter_pipeline")


# ==============================================================================
# Fig 4.3: Sender-Side Protection Flowchart
# ==============================================================================
def make_fig_4_3():
    fig, ax = plt.subplots(figsize=(6.0, 8.2), dpi=300)
    fig.patch.set_facecolor(WHITE)
    ax.set_facecolor(WHITE)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    y = 0.96
    box_w = 0.80
    box_h = 0.055
    x = 0.10

    nodes = [
        ("Start: Select File & Unlock Identity", "User selects file in GUI; verifies local identity is unlocked with NFC/passphrase", "default"),
        ("Execute Native Shatter Engine", "engine.shatter(file_path, key): zlib compress, AES-GCM, RS(12,8) -> 12 shards", "accent"),
        ("Check Cloud Storage Configuration", "Query CloudDispatcher: Are S3-compatible cloud targets configured?", "diamond"),
    ]

    # Node 1
    draw_box(ax, x, y - box_h, box_w, box_h, nodes[0][0] + "\n" + nodes[0][1], fontsize=8)
    draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.035)
    y -= (box_h + 0.035)

    # Node 2
    draw_box(ax, x, y - box_h, box_w, box_h, nodes[1][0] + "\n" + nodes[1][1], role="accent", fontsize=8, fontweight="bold")
    draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.035)
    y -= (box_h + 0.035)

    # Node 3: Decision Diamond
    dia_h = 0.065
    pts = [[0.5, y], [0.82, y - dia_h/2], [0.5, y - dia_h], [0.18, y - dia_h/2]]
    dia = plt.Polygon(pts, facecolor="#f0f4f8", edgecolor=ACCENT, linewidth=1.2, zorder=2)
    ax.add_patch(dia)
    ax.text(0.5, y - dia_h/2, "Cloud Storage\nConfigured?", ha="center", va="center",
            fontsize=8, fontweight="bold", color=DARK, zorder=3)

    # Branches from Decision
    # Branch YES: down
    ax.text(0.52, y - dia_h - 0.015, "YES", fontsize=7.5, fontweight="bold", color=ACCENT)
    draw_arrow(ax, 0.5, y - dia_h, 0.5, y - dia_h - 0.04)

    # Branch NO: to side
    ax.text(0.83, y - dia_h/2 + 0.01, "NO", fontsize=7.5, fontweight="bold", color=MUTED)
    draw_arrow(ax, 0.82, y - dia_h/2, 0.92, y - dia_h/2, style="-")
    draw_arrow(ax, 0.92, y - dia_h/2, 0.92, y - dia_h - 0.08, style="-")

    y -= (dia_h + 0.04)

    # Node 4A: Cloud Upload (YES branch)
    draw_box(ax, 0.08, y - box_h, 0.42, box_h, "Concurrent S3 Cloud Upload\nUpload shards 1..11 across S3/R2/B2\nGenerate 7-day presigned GET URLs", role="accent", fontsize=7.5)

    # Node 4B: Offline Mode (NO branch)
    draw_box(ax, 0.54, y - box_h, 0.38, box_h, "Offline / Inline Storage\nAll 12 shards travel inside manifest\n(Payload capped at 10 MB limit)", role="dashed", fontsize=7.5)
    
    draw_arrow(ax, 0.29, y - box_h, 0.45, y - box_h - 0.035)
    draw_arrow(ax, 0.73, y - box_h, 0.55, y - box_h - 0.035)
    y -= (box_h + 0.035)

    # Next steps (converged)
    steps_rest = [
        ("Compile Manifest (courier.build_manifest)", "Record original name, ephemeral key C1, 12 shard SHA-256 hashes, cloud URLs,\nand remaining shard(s) (shard 12 in cloud mode; all 12 in offline mode) inline as Base64", "default"),
        ("Digitally Sign Manifest (vault_service.sign_manifest)", "RSA-PSS-SHA256 signature binding sender identity + receiver public key fingerprint", "default"),
        ("Generate Carrier Noise Image (GhostMap.make_carrier)", "Image.effect_noise((side, side), 12) -> PNG of dimension S >= 1200 px", "default"),
        ("Hide Payload in Carrier Image (GhostMap.hide_payload_in_image)", "Encrypt manifest (AES-256-GCM + RSA-OAEP wrapped key); embed Mode 2 bits into LSBs", "accent"),
        ("Commit to Ledger & Clean Up Workdir", "Wipe plaintext temp shards; record package metadata in local vault_ledger.json", "default"),
        ("Relay Dispatch (Optional Send)", "Rewrap package for recipient; upload in 256 KB resumable chunks to Relay mailbox", "highlight")
    ]

    for title, desc, role in steps_rest:
        draw_box(ax, x, y - box_h, box_w, box_h, f"{title}\n{desc}", role=role, fontsize=7.5)
        if title != steps_rest[-1][0]:
            draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.026)
        y -= (box_h + 0.026)

    save_fig(fig, "fig_4_3_protection_flow")


# ==============================================================================
# Fig 4.4: Receiver-Side Recovery Flowchart
# ==============================================================================
def make_fig_4_4():
    fig, ax = plt.subplots(figsize=(6.0, 8.2), dpi=300)
    fig.patch.set_facecolor(WHITE)
    ax.set_facecolor(WHITE)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    y = 0.96
    box_w = 0.82
    box_h = 0.054
    x = 0.09

    # Step 1
    draw_box(ax, x, y - box_h, box_w, box_h, "Step 1: Inbox Notification & Explicit Consent\nPoller fetches pending transfers; user reviews sender key status and clicks Accept", fontsize=7.5)
    draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.028)
    y -= (box_h + 0.028)

    # Step 2
    draw_box(ax, x, y - box_h, box_w, box_h, "Step 2: Resumable Ghost Map Download (relay_client.py)\nDownload package via HTTP Range requests; verify whole-file SHA-256 commitment", fontsize=7.5)
    draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.028)
    y -= (box_h + 0.028)

    # Step 3
    draw_box(ax, x, y - box_h, box_w, box_h, "Step 3: Ghost Map LSB Extraction (ghost_map.py)\nExtract LSB bits; unwrap AES key with RSA-4096 private key (RSA-OAEP); decrypt manifest", role="accent", fontsize=7.5)
    draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.028)
    y -= (box_h + 0.028)

    # Step 4
    draw_box(ax, x, y - box_h, box_w, box_h, "Step 4: Verify Sender Signature (vault_service.check_sender)\nVerify RSA-PSS signature against pinned public key; reject altered or forwarded packages", fontsize=7.5)
    draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.028)
    y -= (box_h + 0.028)

    # Step 5
    draw_box(ax, x, y - box_h, box_w, box_h, "Step 5: Shard Materialization (courier.fetch_shards)\nDecode inline shard 12 from Base64; download cloud shards 1..11 via presigned URLs; check SHA-256", fontsize=7.5)
    draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.028)
    y -= (box_h + 0.028)

    # Step 6
    draw_box(ax, x, y - box_h, box_w, box_h, "Step 6: Validate Shard Headers & Group by Salt\nInspect 52-byte header (ANSX, ver 2, K=8, N=12); verify CRC32; group by (salt, blob_len)", fontsize=7.5)
    draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.032)
    y -= (box_h + 0.032)

    # Step 7: DECISION DIAMOND
    dia_h = 0.075
    pts = [[0.5, y], [0.82, y - dia_h/2], [0.5, y - dia_h], [0.18, y - dia_h/2]]
    dia = plt.Polygon(pts, facecolor="#fef3f2", edgecolor="#b42318", linewidth=1.4, zorder=2)
    ax.add_patch(dia)
    ax.text(0.5, y - dia_h/2, "At least 8 intact,\nconsistent shards?", ha="center", va="center",
            fontsize=8.5, fontweight="bold", color=DARK, zorder=3)

    # Decision Branch NO
    ax.text(0.83, y - dia_h/2 + 0.015, "NO (< 8)", fontsize=8, fontweight="bold", color="#b42318")
    draw_arrow(ax, 0.82, y - dia_h/2, 0.94, y - dia_h/2, style="-", color="#b42318")
    draw_arrow(ax, 0.94, y - dia_h/2, 0.94, y - dia_h - 0.03, style="->", color="#b42318")
    draw_box(ax, 0.72, y - dia_h - 0.09, 0.25, 0.055, "Abort Reconstruction\nEngineError: Code -10\n(Fewer than 8 shards)", role="dashed", fontsize=7)

    # Decision Branch YES
    ax.text(0.52, y - dia_h - 0.018, "YES (>= 8)", fontsize=8, fontweight="bold", color="#027a48")
    draw_arrow(ax, 0.5, y - dia_h, 0.5, y - dia_h - 0.038, role="accent", lw=1.3)
    y -= (dia_h + 0.038)

    # Step 8
    draw_box(ax, x, y - box_h, box_w, box_h, "Step 8: Reed-Solomon Vandermonde Matrix Inversion\nSelect K=8 shards; construct 8x8 submatrix over GF(2^8); invert via Gaussian elimination", role="accent", fontsize=7.5, fontweight="bold")
    draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.028)
    y -= (box_h + 0.028)

    # Step 9
    draw_box(ax, x, y - box_h, box_w, box_h, "Step 9: Decode Padded AES-GCM Ciphertext Blob\nMultiply inverted matrix with shard vectors to restore original padded ciphertext stream", fontsize=7.5)
    draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.028)
    y -= (box_h + 0.028)

    # Step 10
    draw_box(ax, x, y - box_h, box_w, box_h, "Step 10: AES-256-GCM Decryption & Tag Verification\nVerify authentication tag against AAD header; decrypt raw compressed payload bytes", role="accent", fontsize=7.5)
    draw_arrow(ax, 0.5, y - box_h, 0.5, y - box_h - 0.028)
    y -= (box_h + 0.028)

    # Step 11
    draw_box(ax, x, y - box_h, box_w, box_h, "Step 11: Zlib Decompress & Save Sanitized File\nDecompress zlib payload; verify recovered size; save to Downloads/A.N.Sx Vault/<file>", role="highlight", fontsize=7.5)

    save_fig(fig, "fig_4_4_recovery_flow")


# ==============================================================================
# Fig 4.5: Shard Placement & Erasure Tolerance
# ==============================================================================
def make_fig_4_5():
    fig, ax = plt.subplots(figsize=(6.0, 4.4), dpi=300)
    fig.patch.set_facecolor(WHITE)
    ax.set_facecolor(WHITE)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Header banner
    draw_box(ax, 0.05, 0.85, 0.90, 0.11,
             "Input File shattered into 12 fragments (shatter_engine.cpp)\n"
             "Threshold scheme: RS(12, 8) over GF(2^8) — Any 8 shards rebuild original file",
             role="accent", fontsize=8.5, fontweight="bold")

    draw_arrow(ax, 0.50, 0.85, 0.50, 0.77, lw=1.2)

    # 4 Targets
    cols = [
        ("Target 1: AWS S3", ["Shard 1", "Shard 4", "Shard 7", "Shard 10"], 4, True),
        ("Target 2: Cloudflare R2", ["Shard 2", "Shard 5", "Shard 8", "Shard 11"], 4, False),
        ("Target 3: Backblaze B2", ["Shard 3", "Shard 6", "Shard 9"], 3, False),
        ("Manifest (Ghost Map)", ["Shard 12 (inline)"], 1, False),
    ]

    col_w = 0.20
    gap = 0.025
    x_start = 0.05

    for idx, (target_name, shards, count, crossed) in enumerate(cols):
        cx = x_start + idx * (col_w + gap)
        cy = 0.22
        ch = 0.52

        # Target column container
        role = "dashed" if crossed else ("accent" if idx == 3 else "default")
        draw_box(ax, cx, cy, col_w, ch, "", role=role)
        
        # Target header
        ax.text(cx + col_w/2, cy + ch - 0.035, target_name, ha="center", va="top",
                fontsize=7.5, fontweight="bold", color=DARK)
        ax.text(cx + col_w/2, cy + ch - 0.075, f"({count} shards)", ha="center", va="top",
                fontsize=7, color=MUTED)

        # Shard pills
        sy = cy + ch - 0.12
        for sname in shards:
            pill_fc = "#f0f0f0" if not crossed else "#fee2e2"
            pill_tc = DARK if not crossed else "#991b1b"
            ax.add_patch(FancyBboxPatch((cx + 0.015, sy), col_w - 0.03, 0.065,
                                        boxstyle="round,pad=0.01,rounding_size=0.015",
                                        facecolor=pill_fc, edgecolor=BORDER, linewidth=0.7))
            ax.text(cx + col_w/2, sy + 0.032, sname, ha="center", va="center", fontsize=7.5, color=pill_tc)
            sy -= 0.085

        # If crossed out: Red X over Target 1
        if crossed:
            ax.plot([cx, cx + col_w], [cy, cy + ch], color="#dc2626", linewidth=2.4, zorder=5)
            ax.plot([cx, cx + col_w], [cy + ch, cy], color="#dc2626", linewidth=2.4, zorder=5)
            ax.text(cx + col_w/2, cy + 0.04, "OUTAGE\n(4 shards lost)", ha="center", va="center",
                    fontsize=7.5, fontweight="bold", color="#dc2626",
                    bbox=dict(boxstyle="round,pad=0.2", facecolor=WHITE, edgecolor="#dc2626", lw=1), zorder=6)

    # Surviving Shards Bracket & Callout (Bottom)
    draw_box(ax, 0.28, 0.04, 0.67, 0.13,
             "Surviving Shards: 4 (Target 2) + 3 (Target 3) + 1 (Manifest) = 8 Shards Available\n"
             "Exact Reconstruction Threshold K = 8 Satisfied  -->  File is 100% Recoverable",
             role="highlight", fontsize=8.5, fontweight="bold")

    save_fig(fig, "fig_4_5_shard_placement")


# ==============================================================================
# Fig 4.6: Ghost Map Binary Layout and LSB Embedding
# ==============================================================================
def make_fig_4_6():
    fig, ax = plt.subplots(figsize=(6.0, 5.4), dpi=300)
    fig.patch.set_facecolor(WHITE)
    ax.set_facecolor(WHITE)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(0.04, 0.94, "PANEL A: Mode 2 Binary Encapsulation Layout (ghost_map.py)",
            fontsize=8.5, fontweight="bold", color=DARK)

    # Panel A: Horizontal packet byte layout
    y_layout = 0.72
    fields = [
        ("Magic\n'ANSX'", 0.04, 0.11, "4 B", "#eeeeee"),
        ("Mode\n0x02", 0.15, 0.08, "1 B", ACCENT_LIGHT),
        ("Payload Len\nplen", 0.23, 0.13, "4 B", "#eeeeee"),
        ("RSA Len\nrsa_len", 0.36, 0.12, "2 B", "#eeeeee"),
        ("RSA-OAEP Wrapped Key\n(Wrapped AES-256 Key)", 0.48, 0.22, "512 B (RSA-4096)", ACCENT_LIGHT),
        ("GCM IV\nnonce", 0.70, 0.10, "12 B", "#eeeeee"),
        ("AES-GCM Ciphertext + Tag\n(JSON Manifest + 16 B Tag)", 0.80, 0.16, "Variable", ACCENT),
    ]

    for title, fx, fw, sz, col in fields:
        tc = WHITE if col == ACCENT else DARK
        ax.add_patch(Rectangle((fx, y_layout), fw, 0.15, facecolor=col, edgecolor=BORDER, linewidth=0.9))
        ax.text(fx + fw/2, y_layout + 0.085, title, ha="center", va="center", fontsize=7, color=tc, fontweight="bold")
        ax.text(fx + fw/2, y_layout + 0.025, sz, ha="center", va="center", fontsize=6.5, color=tc)

    # Panel B: LSB Steganographic Pixel Embedding
    ax.text(0.04, 0.58, "PANEL B: Least Significant Bit (LSB) Steganographic Mapping",
            fontsize=8.5, fontweight="bold", color=DARK)

    # Bit stream
    ax.text(0.06, 0.48, "Binary Stream from Panel A: ...  b0   b1   b2   b3   b4   b5  ...",
            fontsize=8, family="monospace", color=DARK)
    
    # 24-bit RGB Pixel Zoom
    px_x = 0.06
    px_y = 0.18
    px_w = 0.88
    px_h = 0.24

    draw_box(ax, px_x, px_y, px_w, px_h, "", role="container")
    ax.text(px_x + 0.02, px_y + px_h - 0.03, "Carrier Image 24-bit RGB Pixel Zoom (3 bits capacity per pixel)",
            fontsize=8, fontweight="bold", color=DARK)

    # Three channels: R, G, B
    channels = [
        ("RED Channel Byte", "b7 b6 b5 b4 b3 b2 b1 [b0]", "b0", "#fee2e2", 0.09),
        ("GREEN Channel Byte", "b7 b6 b5 b4 b3 b2 b1 [b1]", "b1", "#dcfce7", 0.38),
        ("BLUE Channel Byte", "b7 b6 b5 b4 b3 b2 b1 [b2]", "b2", "#dbeafe", 0.67),
    ]

    for cname, bitrepr, embed_bit, bgc, cx in channels:
        ax.add_patch(FancyBboxPatch((cx, px_y + 0.03), 0.25, 0.13,
                                    boxstyle="round,pad=0.01,rounding_size=0.02",
                                    facecolor=bgc, edgecolor=BORDER, linewidth=0.8))
        ax.text(cx + 0.125, px_y + 0.125, cname, ha="center", va="center", fontsize=7.5, fontweight="bold", color=DARK)
        ax.text(cx + 0.125, px_y + 0.085, bitrepr, ha="center", va="center", fontsize=7, family="monospace", color=DARK)
        ax.text(cx + 0.125, px_y + 0.050, f"LSB bit 0 replaces with {embed_bit}",
                ha="center", va="center", fontsize=6.8, color=ACCENT, fontweight="bold")

    # Formula Callout (Bottom)
    ax.text(0.50, 0.06,
            "Bitwise Merger:  merged_byte = (cover_byte & ~1) | payload_bit\n"
            "Carrier Dimension: side = max(1200, ceil(sqrt(bits / 3)) + 8) px  -->  1,440,000 pixels minimum",
            ha="center", va="center", fontsize=7.8, color=MUTED, style="italic")

    save_fig(fig, "fig_4_6_ghostmap_layout")


# ==============================================================================
# Fig 4.7: Relay Protocol Sequence Diagram
# ==============================================================================
def make_fig_4_7():
    fig, ax = plt.subplots(figsize=(6.0, 7.2), dpi=300)
    fig.patch.set_facecolor(WHITE)
    ax.set_facecolor(WHITE)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Lifeline X coordinates
    lx_send = 0.14
    lx_relay = 0.50
    lx_recv = 0.86

    # Headers
    draw_box(ax, lx_send - 0.10, 0.91, 0.20, 0.065, "SENDER CLIENT\n(relay_client.py)", role="accent", fontsize=8, fontweight="bold")
    draw_box(ax, lx_relay - 0.11, 0.91, 0.22, 0.065, "RELAY SERVER\n(relay/server.py)", role="highlight", fontsize=8, fontweight="bold")
    draw_box(ax, lx_recv - 0.10, 0.91, 0.20, 0.065, "RECEIVER CLIENT\n(SyncPoller)", role="accent", fontsize=8, fontweight="bold")

    # Vertical lifelines
    for lx in (lx_send, lx_relay, lx_recv):
        ax.plot([lx, lx], [0.04, 0.91], linestyle="--", color="#888888", linewidth=1.0, zorder=1)

    # Sequence Messages
    msgs = [
        # (y, from_x, to_x, label, sublabel)
        (0.83, lx_send, lx_relay, "POST /v1/transfers (to, size, sha256)", "Headers: X-ANSX-User, Ts, Nonce, Sig (RSA-PSS)"),
        (0.77, lx_relay, lx_send, "201 Created {id: tid, chunk_size: 256KB, n_chunks}", "Allocates .part buffer on relay"),
        (0.70, lx_send, lx_relay, "PUT /v1/transfers/{tid}/chunks/{idx} (idx = 0..n-1)", "Body: 256 KB chunk bytes + X-Chunk-SHA256"),
        (0.64, lx_relay, lx_send, "200 OK {ok: true, idx: idx}", "Repeats for each chunk (resumable)"),
        (0.57, lx_send, lx_relay, "POST /v1/transfers/{tid}/complete", "Sender signals upload finish"),
        (0.51, lx_relay, lx_relay, "Verify SHA-256 commitment -> state = 'ready'", "Self-action: renames .part -> .bin"),
        (0.44, lx_recv, lx_relay, "GET /v1/inbox (signed heartbeat poll, 8s)", "Checks for pending deliveries"),
        (0.38, lx_relay, lx_recv, "200 OK [{id, from: 'sender', fingerprint, size}]", "Displays transfer in UI inbox"),
        (0.31, lx_recv, lx_recv, "Receiver reviews key badge & clicks Accept", "Self-action: explicit user consent"),
        (0.24, lx_recv, lx_relay, "GET /v1/transfers/{tid}/download", "HTTP Range: bytes=0- (resumable stream)"),
        (0.18, lx_relay, lx_recv, "206 Partial Content (streams Ghost Map PNG)", "Transfers encrypted blob"),
        (0.12, lx_recv, lx_relay, "POST /v1/transfers/{tid}/ack", "Receiver verified SHA-256 match"),
        (0.06, lx_relay, lx_relay, "Purge blob: rm_blob(tid) -> state = 'delivered'", "Relay ephemeral mailbox cleaned"),
    ]

    for y_pos, x1, x2, lbl, sublbl in msgs:
        if x1 == x2:  # Self-action
            ax.add_patch(FancyBboxPatch((x1 - 0.02, y_pos - 0.02), 0.04, 0.04,
                                        boxstyle="round,pad=0.01", facecolor="#f0f0f0", edgecolor=BORDER, lw=0.8, zorder=2))
            ax.text(x1 + 0.03, y_pos, lbl, fontsize=7.2, fontweight="bold", color=DARK, va="center")
            if sublbl:
                ax.text(x1 + 0.03, y_pos - 0.022, sublbl, fontsize=6.8, color=MUTED, va="center")
        else:
            draw_arrow(ax, x1, y_pos, x2, y_pos, role="accent" if "POST" in lbl or "GET" in lbl else "default", lw=1.2)
            mid_x = (x1 + x2) / 2
            ax.text(mid_x, y_pos + 0.014, lbl, ha="center", va="bottom", fontsize=7.2, fontweight="bold", color=DARK)
            if sublbl:
                ax.text(mid_x, y_pos - 0.014, sublbl, ha="center", va="top", fontsize=6.8, color=MUTED)

    save_fig(fig, "fig_4_7_relay_protocol")


# ==============================================================================
# Fig 4.8: Smart Contract Interaction Diagram
# ==============================================================================
def make_fig_4_8():
    fig, ax = plt.subplots(figsize=(6.0, 4.8), dpi=300)
    fig.patch.set_facecolor(WHITE)
    ax.set_facecolor(WHITE)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Enclosing dashed boundary (Polygon Amoy)
    draw_box(ax, 0.03, 0.03, 0.94, 0.92, "", role="dashed")
    ax.text(0.06, 0.91, "POLYGON AMOY TESTNET (CHAIN ID 80002) — OPTIONAL DECENTRALIZED LAYER",
            fontsize=8, fontweight="bold", color=MUTED)

    # 1. ANSXRegistry.sol
    draw_box(ax, 0.06, 0.52, 0.88, 0.35, "", role="container")
    ax.text(0.09, 0.83, "1. ANSXRegistry.sol — Public Identity & Key Directory",
            fontsize=8.5, fontweight="bold", color=DARK)

    reg_methods = [
        ("registerProfile(username, pubKey, ipAddr, ethAddr)",
         "Public key registration. Requires ethAddr == msg.sender (wallet proof). First-come-first-served."),
        ("updateIP(username, ipAddr)",
         "Updates host endpoint IP. Enforces msg.sender == profile.owner."),
        ("getPublicKey(username) & getEthAddress(username)",
         "Public read-only getters for peer identity and RSA-4096 key lookup."),
    ]

    ry = 0.77
    for sig, desc in reg_methods:
        ax.text(0.09, ry, f"• {sig}", fontsize=7.5, fontweight="bold", color=ACCENT)
        ax.text(0.12, ry - 0.03, desc, fontsize=7, color=DARK)
        ry -= 0.065

    # 2. SessionBroker.sol
    draw_box(ax, 0.06, 0.06, 0.88, 0.42, "", role="container")
    ax.text(0.09, 0.44, "2. SessionBroker.sol — On-Chain Session Signaling Layer",
            fontsize=8.5, fontweight="bold", color=DARK)

    brk_methods = [
        ("postOffer(recipient, senderUsername, encryptedCode, ttlSeconds)",
         "Sender posts session code encrypted with receiver's RSA key (RSA-OAEP). Emits OfferPosted."),
        ("getActiveOffers(recipient)",
         "Receiver queries active offers for their address; decrypts session code with private key."),
        ("claimOffer(offerIndex)",
         "Receiver marks offer claimed (claimed = true) on-chain to prevent replay attacks."),
    ]

    by = 0.38
    for sig, desc in brk_methods:
        ax.text(0.09, by, f"• {sig}", fontsize=7.5, fontweight="bold", color=ACCENT)
        ax.text(0.12, by - 0.03, desc, fontsize=7, color=DARK)
        by -= 0.065

    # Interaction Arrow between Registry and Broker
    draw_arrow(ax, 0.50, 0.52, 0.50, 0.48, label="Resolves recipient address & public key",
               label_offset=(0, 0.015), role="default", lw=1.0)

    save_fig(fig, "fig_4_8_smart_contracts")


# ==============================================================================
# Fig 5.1: PN532 to Arduino Wiring Schematic
# ==============================================================================
def make_fig_5_1():
    fig, ax = plt.subplots(figsize=(6.0, 5.2), dpi=300)
    fig.patch.set_facecolor(WHITE)
    ax.set_facecolor(WHITE)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Left: Arduino Uno
    draw_box(ax, 0.05, 0.24, 0.34, 0.68, "", role="container")
    ax.text(0.22, 0.88, "ARDUINO UNO / NANO\n(arduino_nfc.ino)", ha="center", va="center",
            fontsize=8.5, fontweight="bold", color=DARK)

    # Right: Adafruit PN532 Breakout
    draw_box(ax, 0.61, 0.24, 0.34, 0.68, "", role="container")
    ax.text(0.78, 0.88, "ADAFRUIT PN532 NFC\n(RFID Breakout)", ha="center", va="center",
            fontsize=8.5, fontweight="bold", color=DARK)

    # DIP switch configuration box inside PN532
    draw_box(ax, 0.63, 0.70, 0.30, 0.12,
             "I2C MODE CONFIGURATION\n"
             "Adafruit: SEL0=1 (HIGH), SEL1=0 (LOW)\n"
             "Elechouse: SW1=0 (OFF), SW2=1 (ON)",
             role="accent", fontsize=7, fontweight="bold")

    # Pins list: (Label Left, Y, Label Right, Wire Color, Wire Name)
    wires = [
        ("5V (Power)", 0.65, "VCC (Power)", "#dc2626", "Power +5V"),
        ("GND (Ground)", 0.57, "GND (Ground)", "#111111", "Ground"),
        ("A4 (SDA)", 0.49, "SDA (I2C Data)", ACCENT, "I2C SDA"),
        ("A5 (SCL)", 0.41, "SCL (I2C Clock)", "#d97706", "I2C SCL"),
        ("D2 (IRQ Pin)", 0.33, "IRQ (Interrupt)", "#16a34a", "PN532_IRQ (2)"),
        ("D3 (Reset Pin)", 0.25, "RST0 (Reset)", "#7c3aed", "PN532_RESET (3)"),
    ]

    for ard_pin, py, nfc_pin, color, annot in wires:
        # Arduino pin box
        ax.add_patch(Rectangle((0.26, py - 0.025), 0.12, 0.05, facecolor="#f3f4f6", edgecolor=BORDER, lw=0.7))
        ax.text(0.20, py, ard_pin, ha="right", va="center", fontsize=7.5, color=DARK, fontweight="bold")

        # PN532 pin box
        ax.add_patch(Rectangle((0.62, py - 0.025), 0.12, 0.05, facecolor="#f3f4f6", edgecolor=BORDER, lw=0.7))
        ax.text(0.80, py, nfc_pin, ha="left", va="center", fontsize=7.5, color=DARK, fontweight="bold")

        # Connection wire
        ax.plot([0.38, 0.62], [py, py], color=color, linewidth=1.8, zorder=3)
        ax.text(0.50, py + 0.015, annot, ha="center", va="bottom", fontsize=6.8, color=color, fontweight="bold")

    # Bottom USB Serial Link to Workstation
    draw_box(ax, 0.05, 0.04, 0.90, 0.14,
             "HOST WORKSTATION CONNECTION\n"
             "USB Serial Interface: 115,200 Baud, 8N1 (PySerial in nfc_serial.py)\n"
             "Card Target: MIFARE Classic 1K — Sector 1, Block 4 (DATA_BLOCK) & Block 7 (TRAILER)",
             role="default", fontsize=7.5)

    save_fig(fig, "fig_5_1_pn532_wiring")


# ==============================================================================
# Mermaid Source Exporter (.mmd)
# ==============================================================================
def export_mermaid_sources():
    sources = {
        "fig_4_1_architecture.mmd": """graph TB
    subgraph SENDER["Sender Client (PyQt6)"]
        UI_S["PyQt6 GUI / Controller"]
        VS_S["Vault Service (vault_service.py)"]
        ENG_S["Shatter Engine (C++17)"]
        CD_S["Cloud Dispatcher (boto3)"]
        GM_S["Ghost Map Embedder"]
        UI_S --> VS_S
        VS_S --> ENG_S
        VS_S --> CD_S
        VS_S --> GM_S
    end

    subgraph NFC_S["Hardware Security Root"]
        ARD_S["Arduino Uno + PN532"]
        TAG_S["MIFARE Classic 1K Card"]
        ARD_S --- TAG_S
    end
    NFC_S -- "USB Serial 115200 baud" --> SENDER

    subgraph RELAY["FastAPI Relay Server"]
        MB["Resumable Mailbox (256 KB Chunks)"]
        DIR["Public Key Directory"]
        DB["SQLite WAL (relay.db)"]
        MB --- DB
        DIR --- DB
    end

    subgraph CLOUD["Multi-Cloud Storage (11 Shards)"]
        S3["AWS S3 (4 shards)"]
        R2["Cloudflare R2 (4 shards)"]
        B2["Backblaze B2 (3 shards)"]
    end

    subgraph RECEIVER["Receiver Client (PyQt6)"]
        UI_R["PyQt6 GUI / SyncPoller"]
        VS_R["Reconstruct Service"]
        ENG_R["Unshatter Engine (C++17)"]
        SR_R["Shard Retriever"]
        GM_R["Ghost Map Extractor"]
        UI_R --> VS_R
        VS_R --> ENG_R
        VS_R --> SR_R
        VS_R --> GM_R
    end

    subgraph NFC_R["Receiver Hardware Root"]
        ARD_R["Arduino Uno + PN532"]
        TAG_R["MIFARE Classic 1K Card"]
        ARD_R --- TAG_R
    end
    NFC_R -- "USB Serial 115200 baud" --> RECEIVER

    subgraph CHAIN["Optional: Polygon Amoy Smart Contracts"]
        REG["ANSXRegistry.sol"]
        SB["SessionBroker.sol"]
    end

    SENDER -- "Channel 1: Ghost Map Upload" --> RELAY
    RELAY -- "Channel 1: Range Download" --> RECEIVER
    SENDER -- "Channel 2: 11 Shards Upload" --> CLOUD
    CLOUD -- "Channel 2: Presigned GET" --> RECEIVER
    SENDER -. "Optional Registry" .-> CHAIN
    RECEIVER -. "Optional Signaling" .-> CHAIN
""",

        "fig_4_2_shatter_pipeline.mmd": """flowchart TD
    A["Raw Input File"] --> B["zlib Compression (prepend 8B raw_len)"]
    B --> C["HKDF-SHA256 Key Derivation<br/>Salt (32B) + Ephemeral Key (C1)"]
    C --> D["AES-256-GCM Encryption<br/>12B Nonce, 16B Tag, AAD bound"]
    D --> E["Zero-Padding to Multiple of K=8"]
    E --> F["RS(12,8) Vandermonde Encoding over GF(2^8)<br/>V[n][k] = (x_n)^k"]
    F --> G["Prepend 52-Byte Binary Header<br/>ANSX | ver 2 | idx | K=8 | N=12 | salt(32) | len(8) | crc32(4)"]
    G --> H["12 Shard Files (.ansx)<br/>fragment_1.ansx ... fragment_12.ansx"]
""",

        "fig_4_3_protection_flow.mmd": """flowchart TD
    Start["Start: File Selection & Identity Unlock"] --> Shatter["Native Engine Shatter<br/>zlib -> AES-GCM -> RS(12,8) in workdir"]
    Shatter --> Decision{"Cloud Storage<br/>Configured?"}
    Decision -- Yes --> UploadCloud["Concurrent S3 Upload<br/>Shards 1..11 across S3/R2/B2<br/>Generate 7-day presigned URLs"]
    Decision -- No --> Offline["Offline Mode<br/>All 12 shards stay local (inline)<br/>Capped at 10 MB limit"]
    UploadCloud --> Manifest["Compile Manifest (courier.py)<br/>Original name, key C1, 12 hashes, URLs,<br/>Shard 12 inline Base64"]
    Offline --> Manifest
    Manifest --> Sign["Sign Manifest (vault_service.py)<br/>RSA-PSS-SHA256 binding sender + recipient"]
    Sign --> Carrier["Make Carrier Image (ghost_map.py)<br/>Image.effect_noise -> PNG >= 1200x1200 px"]
    Carrier --> Embed["Hide Payload in Image<br/>AES-GCM + RSA-OAEP wrapped key<br/>Embed Mode 2 bits in LSBs"]
    Embed --> Cleanup["Clean Up Workdir & Update Ledger<br/>Wipe temp files; record in vault_ledger.json"]
    Cleanup --> Relay["Optional Send via Relay<br/>Upload in 256 KB resumable chunks"]
""",

        "fig_4_4_recovery_flow.mmd": """flowchart TD
    Start["Start: Receiver Accepts in Inbox"] --> Download["Resumable Download from Relay<br/>HTTP Range download of Ghost Map PNG"]
    Download --> LSB["Ghost Map LSB Extraction<br/>Unwrap AES key (RSA-OAEP); decrypt manifest"]
    LSB --> SigCheck["Verify Sender Signature<br/>RSA-PSS check against pinned public key"]
    SigCheck --> Fetch["Materialize Shards (courier.fetch_shards)<br/>Decode inline shard 12; fetch cloud shards 1..11"]
    Fetch --> Validate["Validate 52-Byte Headers & CRC32<br/>Group shards by matching salt and blob_len"]
    Validate --> Decision{"At least 8 valid<br/>intact shards?"}
    Decision -- No --> Abort["Abort Reconstruction<br/>EngineError Code -10<br/>Fewer than K=8 shards"]
    Decision -- Yes --> Invert["Vandermonde Matrix Inversion<br/>Select K=8 shards; invert 8x8 matrix over GF(2^8)"]
    Invert --> Decode["Decode Padded Ciphertext Blob<br/>Matrix-vector multiplication restores stream"]
    Decode --> Decrypt["AES-256-GCM Decryption<br/>Verify tag; decrypt compressed payload"]
    Decrypt --> Decompress["Zlib Decompress & Save Sanitized File<br/>Save to Downloads/A.N.Sx Vault/<file>"]
""",

        "fig_4_5_shard_placement.mmd": """graph TD
    File["Original Input File"] --> Engine["RS(12, 8) Shatter Engine"]
    Engine --> T1["Target 1: AWS S3<br/>Shards 1, 4, 7, 10 (4 shards)"]
    Engine --> T2["Target 2: Cloudflare R2<br/>Shards 2, 5, 8, 11 (4 shards)"]
    Engine --> T3["Target 3: Backblaze B2<br/>Shards 3, 6, 9 (3 shards)"]
    Engine --> TM["Secure Manifest<br/>Shard 12 inline (1 shard)"]

    subgraph OUTAGE["OUTAGE SIMULATION"]
        T1 -. "FAILURE (4 shards lost)" .-> X["X"]
    end

    subgraph SURVIVORS["SURVIVING SHARDS"]
        T2
        T3
        TM
    end

    SURVIVORS --> Rec["Total Available: 4 + 3 + 1 = 8 Shards<br/>Threshold K=8 Met -> 100% Recoverable"]
""",

        "fig_4_6_ghostmap_layout.mmd": """flowchart TD
    subgraph Mode2["Mode 2 Binary Container Layout"]
        M1["Magic: 'ANSX' (4B)"] --- M2["Mode: 0x02 (1B)"]
        M2 --- M3["Payload Len: uint32 BE (4B)"]
        M3 --- M4["RSA Len: uint16 BE (2B) = 512"]
        M4 --- M5["RSA-OAEP Wrapped Key (512B)"]
        M5 --- M6["Nonce IV (12B)"]
        M6 --- M7["AES-256-GCM Ciphertext + Tag"]
    end

    subgraph LSB["LSB Pixel Steganography (24-bit RGB)"]
        P1["Pixel 1: Red byte (b0) | Green byte (b1) | Blue byte (b2)"]
        P2["Pixel 2: Red byte (b3) | Green byte (b4) | Blue byte (b5)"]
        P3["... sequential 3 bits per pixel across S >= 1200 px ..."]
    end

    Mode2 --> LSB
""",

        "fig_4_7_relay_protocol.mmd": """sequenceDiagram
    autonumber
    actor Sender as Sender Client
    participant Relay as FastAPI Relay Server
    actor Receiver as Receiver Client

    Note over Sender,Relay: Authentication: X-ANSX-User, Ts, Nonce, Sig (RSA-PSS)
    Sender->>Relay: POST /v1/transfers (to, size, sha256)
    Relay-->>Sender: 201 Created {id: tid, chunk_size: 256KB, n_chunks}

    loop For each 256 KB chunk
        Sender->>Relay: PUT /v1/transfers/{tid}/chunks/{idx} (data + X-Chunk-SHA256)
        Relay-->>Sender: 200 OK {ok: true, idx: idx}
    end

    Sender->>Relay: POST /v1/transfers/{tid}/complete
    Note over Relay: Validates whole-file SHA-256; state = ready

    Receiver->>Relay: GET /v1/inbox (SyncPoller every 8s)
    Relay-->>Receiver: 200 OK [{id, from, fingerprint, size}]

    Note over Receiver: User reviews sender trust status and clicks Accept

    Receiver->>Relay: GET /v1/transfers/{tid}/download (HTTP Range: bytes=0-)
    Relay-->>Receiver: 206 Partial Content (streams Ghost Map PNG)

    Note over Receiver: Verifies SHA-256 against commitment

    Receiver->>Relay: POST /v1/transfers/{tid}/ack
    Note over Relay: State = delivered; purges blob immediately (rm_blob)
    Relay-->>Receiver: 200 OK {state: delivered}
""",

        "fig_4_8_smart_contracts.mmd": """classDiagram
    class ANSXRegistry {
        +registerProfile(username, pubKey, ipAddr, ethAddr)
        +updateIP(username, ipAddr)
        +getPublicKey(username) string
        +getEthAddress(username) address
        +isUserRegistered(username) bool
    }

    class SessionBroker {
        +postOffer(recipient, senderUsername, encryptedCode, ttlSeconds)
        +getActiveOffers(recipient) Offer[]
        +claimOffer(offerIndex)
        +getOfferCount(recipient) uint256
    }

    ANSXRegistry <.. SessionBroker : Resolves recipient Ethereum address & public key
""",

        "fig_5_1_pn532_wiring.mmd": """graph LR
    subgraph ARDUINO["Arduino Uno / Nano"]
        A_5V["5V"]
        A_GND["GND"]
        A_A4["A4 (SDA)"]
        A_A5["A5 (SCL)"]
        A_D2["D2 (PN532_IRQ)"]
        A_D3["D3 (PN532_RESET)"]
        A_USB["USB Serial (115200 baud)"]
    end

    subgraph PN532["Adafruit PN532 Breakout"]
        P_VCC["VCC"]
        P_GND["GND"]
        P_SDA["SDA"]
        P_SCL["SCL"]
        P_IRQ["IRQ"]
        P_RST["RST0"]
        P_CFG["I2C Mode: SEL0=1, SEL1=0"]
    end

    A_5V === P_VCC
    A_GND === P_GND
    A_A4 === P_SDA
    A_A5 === P_SCL
    A_D2 === P_IRQ
    A_D3 === P_RST

    subgraph CARD["MIFARE Classic 1K RFID Card"]
        C_SEC["Sector 1, Block 4: 16B Secret"]
        C_TRL["Sector 1, Block 7: Key A/B"]
    end
    PN532 -. "13.56 MHz RF Field" .- CARD
"""
    }

    for fname, content in sources.items():
        path = FIG_DIR / fname
        with open(path, "w", encoding="utf-8") as f:
            f.write(content.strip() + "\n")
        print(f"Saved: {fname}")


if __name__ == "__main__":
    make_fig_4_1()
    make_fig_4_2()
    make_fig_4_3()
    make_fig_4_4()
    make_fig_4_5()
    make_fig_4_6()
    make_fig_4_7()
    make_fig_4_8()
    make_fig_5_1()
    export_mermaid_sources()
    print("All system diagrams generated successfully.")
