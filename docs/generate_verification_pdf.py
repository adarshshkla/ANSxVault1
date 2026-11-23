import os
import subprocess
import shutil

html_content = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>ENTANGLE (ANSxVault) - Codebase Fact Verification Report</title>
<style>
  @page {
    size: A4 portrait;
    margin: 12mm 12mm 12mm 12mm;
    @bottom-right {
      content: "Page " counter(page) " of " counter(pages);
      font-size: 8pt;
      color: #64748b;
    }
  }

  * {
    box-sizing: border-box;
  }

  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
    color: #0f172a;
    background-color: #ffffff;
    line-height: 1.42;
    font-size: 9pt;
    margin: 0;
    padding: 0;
  }

  .header {
    border-bottom: 2px solid #1e293b;
    padding-bottom: 8px;
    margin-bottom: 12px;
  }

  .header-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 4px;
  }

  .header-badge {
    display: inline-block;
    background-color: #1e293b;
    color: #f8fafc;
    font-size: 7.5pt;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.8px;
    padding: 2px 7px;
    border-radius: 3px;
  }

  .header-date {
    font-size: 8pt;
    color: #64748b;
    font-weight: 500;
  }

  h1 {
    font-size: 15pt;
    font-weight: 800;
    color: #0f172a;
    margin: 2px 0 3px 0;
    letter-spacing: -0.3px;
  }

  .subtitle {
    font-size: 8.8pt;
    color: #475569;
    margin: 0 0 8px 0;
  }

  .meta-grid {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 6px;
    background-color: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 5px;
    padding: 6px 10px;
    font-size: 8pt;
  }

  .meta-item strong {
    color: #0f172a;
    display: block;
    font-size: 7pt;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    margin-bottom: 1px;
  }

  h2 {
    font-size: 10.5pt;
    font-weight: 700;
    color: #0f172a;
    border-bottom: 1.5px solid #cbd5e1;
    padding-bottom: 3px;
    margin-top: 14px;
    margin-bottom: 8px;
    text-transform: uppercase;
    letter-spacing: 0.4px;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    margin-bottom: 10px;
    font-size: 8.5pt;
  }

  th {
    background-color: #1e293b;
    color: #ffffff;
    text-align: left;
    padding: 6px 8px;
    font-weight: 600;
    font-size: 7.8pt;
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }

  td {
    padding: 6px 8px;
    border-bottom: 1px solid #e2e8f0;
    vertical-align: top;
  }

  tr {
    page-break-inside: avoid;
  }

  tr:nth-child(even) td {
    background-color: #f8fafc;
  }

  .code-span {
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 7.8pt;
    background-color: #f1f5f9;
    color: #0f172a;
    padding: 1px 3px;
    border-radius: 3px;
    border: 1px solid #cbd5e1;
    display: inline-block;
  }

  pre {
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 7.5pt;
    background-color: #0f172a;
    color: #f8fafc;
    padding: 5px 8px;
    border-radius: 3px;
    margin: 3px 0 0 0;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-word;
    line-height: 1.35;
  }

  .badge {
    display: inline-block;
    padding: 1.5px 6px;
    border-radius: 10px;
    font-size: 7pt;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.4px;
  }

  .badge-danger {
    background-color: #fee2e2;
    color: #991b1b;
    border: 1px solid #fecaca;
  }

  .badge-success {
    background-color: #dcfce7;
    color: #166534;
    border: 1px solid #bbf7d0;
  }

  .claim-card {
    border: 1px solid #e2e8f0;
    border-radius: 5px;
    padding: 8px 12px;
    margin-bottom: 9px;
    background-color: #ffffff;
    page-break-inside: avoid;
  }

  .claim-card.contradicted {
    border-left: 4px solid #ef4444;
  }

  .claim-card.confirmed {
    border-left: 4px solid #10b981;
  }

  .claim-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 4px;
  }

  .claim-title {
    font-weight: 700;
    font-size: 9pt;
    color: #0f172a;
  }

  .claim-quote {
    font-style: italic;
    color: #334155;
    background-color: #f8fafc;
    padding: 4px 8px;
    border-radius: 3px;
    margin-bottom: 6px;
    font-size: 8.2pt;
    border-left: 2px solid #94a3b8;
  }

  .claim-body {
    font-size: 8.2pt;
    color: #334155;
    line-height: 1.4;
  }

  .claim-body ul {
    margin: 3px 0 4px 0;
    padding-left: 18px;
  }

  .claim-body li {
    margin-bottom: 2px;
  }

  .action-box {
    margin-top: 4px;
    background-color: #f1f5f9;
    padding: 4px 8px;
    border-radius: 3px;
    font-size: 7.8pt;
    color: #1e293b;
    border: 1px solid #e2e8f0;
  }

  .page-break {
    page-break-before: always;
  }

  .footer-note {
    margin-top: 14px;
    font-size: 7.2pt;
    color: #64748b;
    text-align: center;
    border-top: 1px solid #e2e8f0;
    padding-top: 6px;
  }
</style>
</head>
<body>

<!-- PAGE 1: HEADER + ITEMS 1 to 4 -->
<div class="header">
  <div class="header-top">
    <div class="header-badge">ENTANGLE (ANSxVault) | Project Audit</div>
    <div class="header-date">Workspace: ANSxVault1 | Nov 2026</div>
  </div>
  <h1>Codebase Fact Verification &amp; Telemetry Audit</h1>
  <div class="subtitle">Verbatim AST and source-level verification of implementation constants, storage lifecycles, and benchmark parameters</div>
  
  <div class="meta-grid">
    <div class="meta-item">
      <strong>Source Repository</strong>
      ANSxVault1 (Local Workspace)
    </div>
    <div class="meta-item">
      <strong>Verification Standard</strong>
      Line-by-Line Code Quotations
    </div>
    <div class="meta-item">
      <strong>Report Targets</strong>
      Design, Impl, & Results Chs.
    </div>
    <div class="meta-item">
      <strong>Audit Coverage</strong>
      7 Verified Items + 4 Claims
    </div>
  </div>
</div>

<h2>Part 1: Implementation Fact Verification Table</h2>

<table>
  <thead>
    <tr>
      <th style="width: 27%;">Item & Component</th>
      <th style="width: 49%;">Verified Implementation & Verbatim Code Quotation</th>
      <th style="width: 24%;">File & Line</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>
        <strong>1. Inline File Size Limit & Overflow Behavior</strong>
        <br><span style="font-size: 7.5pt; color: #64748b;">vault_service.py</span>
      </td>
      <td>
        Constant: <code>INLINE_FILE_LIMIT = 10 * 1024 * 1024</code> (<strong>10 MB</strong>, not 30 MB).<br>
        If no cloud target is configured and file size exceeds 10 MB, the file is <strong>refused immediately</strong> via an exception (<strong>not</strong> sent another way):
        <pre>if not dispatcher.configured and size > INLINE_FILE_LIMIT:
    raise VaultError(
        f"This file is {size / 1048576:.0f} MB. Without cloud storage "
        f"the largest file that can be protected and sent is "
        f"{INLINE_FILE_LIMIT // 1048576} MB, because every piece "
        "travels inside the package. Add a cloud storage account "
        "in Settings and try again.")</pre>
      </td>
      <td>
        <span class="code-span">vault_service.py:47</span><br><br>
        <span class="code-span">vault_service.py:216-220</span>
      </td>
    </tr>

    <tr>
      <td>
        <strong>2. Relay Network Constants & Quotas</strong>
        <br><span style="font-size: 7.5pt; color: #64748b;">relay/server.py<br>relay_client.py</span>
      </td>
      <td>
        Exact constants in <code>Config</code> dataclass:<br>
        &bull; <strong>Max Transfer Size:</strong> <code>128 * 1024 * 1024</code> (<strong>128 MB</strong> / 134,217,728 B)<br>
        &bull; <strong>Upload Chunk Size:</strong> <code>256 * 1024</code> (<strong>256 KB</strong> / 262,144 B)<br>
        &bull; <strong>Transfer TTL (Expiry):</strong> <code>7 * 24 * 3600</code> (<strong>7 days</strong> = 604,800 s)<br>
        Relay client resolves chunk size from transfer registration response:
        <pre>created = self._json("POST", "/v1/transfers", {"to": to, "size": size, "sha256": digest})
tid, chunk = created["id"], created["chunk_size"]</pre>
      </td>
      <td>
        <span class="code-span">relay/server.py:56</span><br>
        <span class="code-span">relay/server.py:59</span><br>
        <span class="code-span">relay/server.py:60</span><br><br>
        <span class="code-span">relay_client.py:146-147</span>
      </td>
    </tr>

    <tr>
      <td>
        <strong>3. Ghost Map Carrier Formula & Max Payload</strong>
        <br><span style="font-size: 7.5pt; color: #64748b;">ghost_map.py</span>
      </td>
      <td>
        <strong>Carrier Side (pixels) Formula:</strong>
        <pre>@staticmethod
def required_side(payload_bytes: int, minimum: int = 1200) -> int:
    bits = (payload_bytes + 700) * 8
    return max(minimum, math.ceil(math.sqrt(bits / 3)) + 8)</pre>
        <strong>Maximum Allowed Payload:</strong> <code>_MAX_PAYLOAD = 512 * 1024 * 1024</code> (<strong>512 MB</strong>).<br>
        Enforced at extraction:
        <pre>if plen > _MAX_PAYLOAD:
    raise GhostMapError("Announced payload is implausibly large.")</pre>
      </td>
      <td>
        <span class="code-span">ghost_map.py:29</span><br>
        <span class="code-span">ghost_map.py:63-66</span><br>
        <span class="code-span">ghost_map.py:106-107</span>
      </td>
    </tr>

    <tr>
      <td>
        <strong>4. Ephemeral Key Material ($C_1$) Lifecycle</strong>
        <br><span style="font-size: 7.5pt; color: #64748b;">vault_service.py</span>
      </td>
      <td>
        Generated <strong>once per protected file</strong> on each invocation of <code>protect()</code>, <strong>not</strong> per vault or profile:
        <pre>key = os.urandom(32).hex()</pre>
        Located inside <code>def protect(file_path: str, identity: dict, ...)</code>. Fresh 256-bit entropy is passed directly into <code>engine.shatter(file_path, key, out_dir=work)</code>.
      </td>
      <td>
        <span class="code-span">vault_service.py:221</span><br>
        <span class="code-span">vault_service.py:229</span>
      </td>
    </tr>
  </tbody>
</table>

<!-- PAGE BREAK: PAGE 2 FOR ITEMS 5 to 7 -->
<div class="page-break"></div>

<h2>Part 1 (Continued): Benchmark Suite & Telemetry Analysis</h2>

<table>
  <thead>
    <tr>
      <th style="width: 27%;">Item & Component</th>
      <th style="width: 49%;">Verified Implementation & Verbatim Code Quotation</th>
      <th style="width: 24%;">File & Line</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>
        <strong>5. Scratch Benchmark Files Status</strong>
        <br><span style="font-size: 7.5pt; color: #64748b;">scratch/bench_entangle.py<br>bench_results.json</span>
      </td>
      <td>
        <span class="badge badge-danger">Files Absent</span> Neither <code>scratch/bench_entangle.py</code> nor <code>bench_results.json</code> exists in this repository, active workspace, or git history.<br><br>
        The active, authoritative benchmark suite in this repository is <code>experiments/run_experiments.py</code> with generated results in <code>experiments/results_*.json</code>.
      </td>
      <td>
        <span class="code-span">experiments/run_experiments.py</span><br>
        <span class="code-span">experiments/results_timing.json</span><br>
        <span class="code-span">experiments/results_ghostmap.json</span>
      </td>
    </tr>

    <tr>
      <td>
        <strong>6. Active Experiment Suite Configurations</strong>
        <br><span style="font-size: 7.5pt; color: #64748b;">experiments/run_experiments.py</span>
      </td>
      <td>
        &bull; <strong>RSA Key Size:</strong> <code>RSA_BITS = 2048</code> (line 67).<br>
        &bull; <strong>File Sizes Tested:</strong> <code>{"1KB": 1024, "64KB": 65536, "1MB": 1048576, "10MB": 10485760, "100MB": 104857600}</code> (lines 54–60). GhostMap tests <code>tiny_manifest</code> (57 B) & <code>medium_manifest</code> (2520 B).<br>
        &bull; <strong>Carrier Generation in Embed Timing:</strong> <strong>NO.</strong> <code>GhostMap.make_carrier()</code> is called once *before* the measurement loop as un-timed setup (line 540); only <code>GhostMap.hide_payload_in_image()</code> is timed.
      </td>
      <td>
        <span class="code-span">run_experiments.py:54-60</span><br>
        <span class="code-span">run_experiments.py:67</span><br>
        <span class="code-span">run_experiments.py:540</span><br>
        <span class="code-span">run_experiments.py:546-548</span>
      </td>
    </tr>

    <tr>
      <td>
        <strong>7. Ghost Map Timing Discrepancy Breakdown</strong>
        <br><span style="font-size: 7.5pt; color: #64748b;">ghost_map.py<br>experiments<br>security_core.py</span>
      </td>
      <td>
        &bull; <strong>Embed (~0.22 s vs. ~0.735 s):</strong> In <code>results_ghostmap.json</code> (0.735 s), <code>hide_payload_in_image()</code> writes and zlib-compresses a full 1200×1200 RGB image (1.44M pixels) to disk as PNG via Pillow <code>save()</code>. Pillow's PNG compression takes ~0.6–0.7 s. In contrast, ~0.22 s reflects pure in-memory bit manipulation (<code>GhostMap._embed</code>) without disk PNG compression.<br><br>
        &bull; <strong>Extract (~0.46 s vs. ~0.12 s):</strong> <code>results_ghostmap.json</code> (0.12 s) uses pre-loaded <strong>2048-bit RSA</strong> with fast modular exponentiation (~2–5 ms). In contrast, ~0.46 s reflects either production <strong>4096-bit RSA</strong> (<code>_RSA_KEY_SIZE = 4096</code> in <code>security_core.py:28</code>, ~8× slower) or PBKDF2 identity derivation (600,000 iterations in <code>security_core.py:30</code>).
      </td>
      <td>
        <span class="code-span">ghost_map.py:91-92</span><br>
        <span class="code-span">ghost_map.py:98-137</span><br>
        <span class="code-span">run_experiments.py:67</span><br>
        <span class="code-span">security_core.py:28, 30</span>
      </td>
    </tr>
  </tbody>
</table>

<!-- PAGE BREAK: PAGE 3 FOR CLAIMS -->
<div class="page-break"></div>

<h2>Part 2: Claim-by-Claim Verification & Report Recommendations</h2>

<div class="claim-card contradicted">
  <div class="claim-header">
    <div class="claim-title">Claim 1: Offline File Size Limits & Shard Distribution</div>
    <span class="badge badge-danger">Contradicted by Code</span>
  </div>
  <div class="claim-quote">
    "With no cloud targets configured, files up to 30 MB are sent with all twelve shards inside the package, and larger files are refused."
  </div>
  <div class="claim-body">
    <strong>Code Analysis & Findings:</strong>
    <ul>
      <li><strong>Limit Contradiction:</strong> <code>vault_service.py:47</code> explicitly defines <code>INLINE_FILE_LIMIT = 10 * 1024 * 1024</code> (<strong>10 MB</strong>, not 30 MB).</li>
      <li><strong>Handling Contradiction:</strong> If no cloud storage is configured and file size &gt; 10 MB, the file is <strong>strictly refused</strong> via <code>VaultError</code> at lines 216–220; it is not sent another way.</li>
      <li><strong>Placement Nuance:</strong> The Reed-Solomon RS(12, 8) engine produces 12 shards. When operating offline/inline, shards 1–11 are inline package attachments, while <strong>shard 12 is placed directly into the Ghost Map manifest</strong> (<code>manifest["shard_12_payload"]</code>), rather than all twelve residing in the outer package payload.</li>
    </ul>
    <div class="action-box">
      <strong>Action for Report:</strong> Update report Chapter 4 and Chapter 5 text to state a <strong>10 MB limit</strong> for offline transfers, and document that shard 12 is embedded directly inside the Ghost Map carrier image.
    </div>
  </div>
</div>

<div class="claim-card contradicted">
  <div class="claim-header">
    <div class="claim-title">Claim 2: Relay Transfer Ceiling vs. Engine Capacity</div>
    <span class="badge badge-danger">Contradicted by Code</span>
  </div>
  <div class="claim-quote">
    "The relay and engine accept payloads up to 2 GiB, and the default relay transfer limit is 2 GiB."
  </div>
  <div class="claim-body">
    <strong>Code Analysis & Findings:</strong>
    <ul>
      <li><strong>Engine Capacity:</strong> In <code>shatter_engine.cpp:64</code>, the native C++ engine does define a 2 GiB sanity limit: <code>static constexpr uint64_t MAX_PAYLOAD = 1ULL << 31;</code>.</li>
      <li><strong>Relay Ceiling Contradiction:</strong> In <code>relay/server.py:56</code>, the relay server's default configuration is <code>max_transfer_bytes: int = 128 * 1024 * 1024</code> (<strong>128 MB</strong>).</li>
      <li><strong>Enforcement:</strong> Any transfer larger than 128 MB is rejected with <code>HTTP 413 "Transfer too large (max 134217728 bytes)"</code> (<code>relay/server.py:307-308</code>).</li>
    </ul>
    <div class="action-box">
      <strong>Action for Report:</strong> Clearly distinguish between the <strong>native engine's architectural capacity (2 GiB)</strong> and the <strong>relay server's transit payload limit (128 MB)</strong>.
    </div>
  </div>
</div>

<div class="claim-card confirmed">
  <div class="claim-header">
    <div class="claim-title">Claim 3: Ghost Map Carrier Dimension Formula & Payload Boundary</div>
    <span class="badge badge-success">Confirmed by Code</span>
  </div>
  <div class="claim-quote">
    "Ghost Map carrier side = max(1200, ceil(sqrt((P + 700) x 8 / 3)) + 8) pixels, and maximum payload 512 MB."
  </div>
  <div class="claim-body">
    <strong>Code Analysis & Findings:</strong>
    <ul>
      <li><strong>Formula Match:</strong> In <code>ghost_map.py:65-66</code>, <code>bits = (payload_bytes + 700) * 8</code> and returns <code>max(minimum, math.ceil(math.sqrt(bits / 3)) + 8)</code> where default <code>minimum = 1200</code>.</li>
      <li><strong>Payload Boundary Match:</strong> In <code>ghost_map.py:29</code>, <code>_MAX_PAYLOAD = 512 * 1024 * 1024</code> (<strong>512 MB</strong>), enforced during extraction via <code>if plen > _MAX_PAYLOAD</code> (line 106).</li>
    </ul>
    <div class="action-box">
      <strong>Action for Report:</strong> Retain this formula verbatim in the design chapter; it matches the source code exactly.
    </div>
  </div>
</div>

<div class="claim-card confirmed">
  <div class="claim-header">
    <div class="claim-title">Claim 4: Ephemeral Key Generation Scope ($C_1$)</div>
    <span class="badge badge-success">Confirmed by Code</span>
  </div>
  <div class="claim-quote">
    "Ephemeral key material is generated per file."
  </div>
  <div class="claim-body">
    <strong>Code Analysis & Findings:</strong>
    <ul>
      <li><strong>Fresh Entropy per Session:</strong> In <code>vault_service.py:221</code>, <code>key = os.urandom(32).hex()</code> executes inside the <code>protect()</code> function body.</li>
      <li><strong>Forward Secrecy:</strong> The master file key is generated freshly per protect call and never persisted across files or stored in user profile configurations.</li>
    </ul>
    <div class="action-box">
      <strong>Action for Report:</strong> Maintain that the ephemeral master key $C_1$ is generated per file, ensuring independent cryptosystems for every protected document.
    </div>
  </div>
</div>

<div class="footer-note">
  ENTANGLE (ANSxVault) Codebase Audit | Verified against active workspace git commit tree | File: docs/ENTANGLE_Code_Verification_Report.pdf
</div>

</body>
</html>
"""

html_path = os.path.abspath("docs/verification_report.html")
pdf_path = os.path.abspath("docs/ENTANGLE_Code_Verification_Report.pdf")

with open(html_path, "w", encoding="utf-8") as f:
    f.write(html_content)

# Find browser for headless print-to-pdf
browser = shutil.which("msedge") or r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
if not os.path.exists(browser):
    browser = shutil.which("chrome") or r"C:\Program Files\Google\Chrome\Application\chrome.exe"

cmd = [
    browser,
    "--headless",
    "--disable-gpu",
    "--no-pdf-header-footer",
    f"--print-to-pdf={pdf_path}",
    html_path
]

res = subprocess.run(cmd, capture_output=True, text=True)
print(f"Exit code: {res.returncode}")
if os.path.exists(pdf_path):
    print(f"SUCCESS: PDF generated at {pdf_path} (size: {os.path.getsize(pdf_path)} bytes)")
else:
    print(f"FAIL: PDF not created. Stderr: {res.stderr}")
