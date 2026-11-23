# ANSxVault — IEEE Experimental Results

## Environment
- **OS**: Windows-10-10.0.26200-SP0
- **CPU**: AMD64 Family 25 Model 124 Stepping 0, AuthenticAMD
- **Cores**: 6 physical / 12 logical
- **RAM**: 16.36 GB
- **Python**: 3.11.2 (tags/v3.11.2:878ead1, Feb  7 2023, 16:38:35) [MSC v.1934 64 bit (AMD64)]
- **Compiler**: c++ (Rev13, Built by MSYS2 project) 15.2.0
- **OpenSSL**: OpenSSL 1.1.1s  1 Nov 2022
- **zlib**: 1.2.13

## Correctness Results

### Round-Trip Tests

| File Size | Original SHA-256 (first 16 B) | Recovered SHA-256 (first 16 B) | Match |
|-----------|-------------------------------|-------------------------------|-------|
| 1KB | `0e0ca23084ffcae8...` | `0e0ca23084ffcae8...` | PASS |
| 64KB | `458ed4bb5c1c332f...` | `458ed4bb5c1c332f...` | PASS |
| 1MB | `3996fec3b10496df...` | `3996fec3b10496df...` | PASS |
| 10MB | `82c8482b2ffc3551...` | `82c8482b2ffc3551...` | PASS |
| 100MB | `fe92d75e294f8c07...` | `fe92d75e294f8c07...` | PASS |

### Erasure-Tolerance Tests (1 MB file)

| Shards Deleted | Within Tolerance? | Recovered? | Pass |
|---------------|-------------------|-----------|------|
| 1 | Yes (<=4) | Yes | PASS |
| 2 | Yes (<=4) | Yes | PASS |
| 4 | Yes (<=4) | Yes | PASS |
| 5 | No (>4) | No | PASS |

### Wrong-Key Rejection

| File Size | Rejected? | Error code |
|-----------|-----------|------------|
| 1KB | PASS (Rejected) | EngineError code=-11 |
| 1MB | PASS (Rejected) | EngineError code=-11 |

**Overall: 14/14 tests passed**

## Performance Timing Results

Repetitions per size: 5

### Shatter (Encrypt + Reed-Solomon encode)

| File Size | Mean (s) | Median (s) | Std Dev (s) | Throughput (MB/s) |
|-----------|----------|------------|-------------|-------------------|
| 1KB | 0.0296 | 0.0116 | 0.0235 | 0.07 |
| 64KB | 0.0369 | 0.0432 | 0.0132 | 2.10 |
| 1MB | 0.1014 | 0.1014 | 0.0023 | 10.35 |
| 10MB | 0.6276 | 0.6226 | 0.0265 | 16.74 |
| 100MB | 5.5319 | 5.5460 | 0.1537 | 18.97 |

### Unshatter (Reed-Solomon decode + Decrypt)

| File Size | Mean (s) | Median (s) | Std Dev (s) | Throughput (MB/s) |
|-----------|----------|------------|-------------|-------------------|
| 1KB | 0.1289 | 0.1260 | 0.0186 | 0.01 |
| 64KB | 0.1387 | 0.1312 | 0.0197 | 0.48 |
| 1MB | 0.1662 | 0.1686 | 0.0228 | 6.43 |
| 10MB | 0.3525 | 0.3618 | 0.0191 | 29.84 |
| 100MB | 2.3612 | 2.3800 | 0.0656 | 44.44 |

## Storage Overhead

| File Size | Original (B) | Total Shards (B) | Overhead Ratio | Overhead % | Shards | Mean Shard (B) |
|-----------|-------------|-----------------|---------------|-----------|-------|----------------|
| 1KB | 1,024 | 2,232 | 2.180x | 118.0% | 12 | 186 |
| 64KB | 65,536 | 99,024 | 1.511x | 51.1% | 12 | 8,252 |
| 1MB | 1,048,576 | 1,574,040 | 1.501x | 50.1% | 12 | 131,170 |
| 10MB | 10,485,760 | 15,734,136 | 1.500x | 50.0% | 12 | 1,311,178 |
| 100MB | 104,857,600 | 157,335,072 | 1.500x | 50.0% | 12 | 13,111,256 |

## GhostMap Embed/Extract Timing

RSA key size: 2048 bits  |  Reps: 5

| Payload | Payload (B) | Carrier px | Image (B) | Embed mean (s) | Extract mean (s) |
|---------|------------|-----------|-----------|---------------|-----------------|
| tiny_manifest | 57 | 1,440,000 | 1,816,820 | 0.7350 | 0.1176 |
| medium_manifest | 2520 | 1,440,000 | 1,821,118 | 0.7193 | 0.1158 |
