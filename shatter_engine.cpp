// shatter_engine.cpp — A.N.Sx Vault | Reed-Solomon shard engine (format v2)
//
// Pipeline:  file -> zlib -> AES-256-GCM -> RS(12,8) over a keyed GF(2^8) -> 12 shards
//
//  * CONFIDENTIALITY + INTEGRITY come from AES-256-GCM. The AES key is
//    HKDF-SHA256(salt, len-prefixed(C1) || len-prefixed(C2)). C1 is the primary
//    secret (the per-vault ephemeral key); C2 is an optional second factor
//    (empty string = unused). A wrong key or any tampering fails GCM verification.
//  * The Galois field polynomial (one of the 16 primitive polynomials of degree 8)
//    and the 12 evaluation points are also derived from the same HKDF output.
//    They make the codec differ per vault, but they are NOT a security boundary:
//    ciphertext is what is protected, not the erasure-code structure.
//  * Every shard is self-describing (52-byte header incl. CRC32), so any 8 intact
//    shards can be located, validated and decoded without a side-car manifest.
//    Corrupt shards are skipped, which is the point of the erasure code.
//
// Shard file layout (big endian):
//   0  magic "ANSX"      4
//   4  version (2)       1
//   5  shard index 0..11 1
//   6  K (8)             1
//   7  N (12)            1
//   8  salt              32
//   40 blob_len          8   length of AES-GCM blob before zero padding
//   48 crc32(data)       4
//   52 data              ceil(blob_len / K) bytes
//
// Portable C++17 (Linux, macOS, Windows). Build: python build_engine.py

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include <zlib.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#if defined(_WIN32)
#  define ANSX_API extern "C" __declspec(dllexport)
#else
#  define ANSX_API extern "C" __attribute__((visibility("default")))
#endif

namespace fs = std::filesystem;
using Bytes = std::vector<unsigned char>;

static const int K_DATA   = 8;
static const int N_SHARDS = 12;
static const int ENGINE_VERSION = 2;
static const size_t HEADER_SIZE = 52;
static const size_t SALT_LEN = 32;
static const size_t GCM_NONCE = 12;
static const size_t GCM_TAG = 16;
static const uint64_t MAX_PAYLOAD = (1ULL << 31) - (32ULL << 20);   // ~2016 MiB cap (keeps compressBound + header safely < INT_MAX)
static const size_t EVP_CHUNK = 1U << 28;                            // 256 MiB per EVP_*Update call (prevents signed int overflow)

struct ScopedCleanse {
    Bytes& buf;
    ~ScopedCleanse() {
        if (!buf.empty()) OPENSSL_cleanse(buf.data(), buf.size());
    }
};

// All 16 primitive polynomials of degree 8 over GF(2) (verified: each generates a group of order 255).
static const uint16_t PRIMITIVE_POLYS[16] = {
    0x11D, 0x12B, 0x12D, 0x14D, 0x15F, 0x163, 0x165, 0x169,
    0x171, 0x187, 0x18D, 0x1A9, 0x1C3, 0x1CF, 0x1E7, 0x1F5};

// ─── Galois field GF(2^8) with a selectable primitive polynomial ─────────────
struct GF {
    unsigned char exp_[512];
    unsigned char log_[256];

    explicit GF(uint16_t poly) {
        int x = 1;
        std::memset(log_, 0, sizeof(log_));
        for (int i = 0; i < 255; i++) {
            exp_[i] = (unsigned char)x;
            log_[x] = (unsigned char)i;
            x <<= 1;
            if (x & 0x100) x ^= poly;
        }
        for (int i = 255; i < 512; i++) exp_[i] = exp_[i - 255];
    }
    unsigned char mul(unsigned char a, unsigned char b) const {
        if (a == 0 || b == 0) return 0;
        return exp_[log_[a] + log_[b]];
    }
    unsigned char inv(unsigned char a) const { return a == 0 ? 0 : exp_[255 - log_[a]]; }
};

static void invert_matrix(const GF& gf, std::vector<Bytes>& matrix, int K) {
    std::vector<Bytes> inv(K, Bytes(K, 0));
    for (int i = 0; i < K; i++) inv[i][i] = 1;

    for (int i = 0; i < K; i++) {
        if (matrix[i][i] == 0) {
            for (int r = i + 1; r < K; r++) {
                if (matrix[r][i] != 0) {
                    std::swap(matrix[i], matrix[r]);
                    std::swap(inv[i], inv[r]);
                    break;
                }
            }
        }
        unsigned char pivot = matrix[i][i];
        if (pivot == 0) throw std::runtime_error("singular matrix");
        unsigned char pivot_inv = gf.inv(pivot);
        for (int j = 0; j < K; j++) {
            matrix[i][j] = gf.mul(matrix[i][j], pivot_inv);
            inv[i][j] = gf.mul(inv[i][j], pivot_inv);
        }
        for (int r = 0; r < K; r++) {
            if (r == i) continue;
            unsigned char factor = matrix[r][i];
            if (!factor) continue;
            for (int j = 0; j < K; j++) {
                matrix[r][j] ^= gf.mul(factor, matrix[i][j]);
                inv[r][j] ^= gf.mul(factor, inv[i][j]);
            }
        }
    }
    matrix = inv;
}

// ─── HKDF-SHA256 (RFC 5869) ──────────────────────────────────────────────────
static Bytes hmac_sha256(const Bytes& key, const unsigned char* data, size_t len) {
    Bytes out(32);
    unsigned int outlen = 0;
    if (!HMAC(EVP_sha256(), key.empty() ? (const void*)"" : key.data(), (int)key.size(), data, len, out.data(), &outlen))
        throw std::runtime_error("HMAC failed");
    return out;
}

static Bytes hkdf_extract(const Bytes& salt, const Bytes& ikm) {
    return hmac_sha256(salt, ikm.data(), ikm.size());
}

static Bytes hkdf_expand(const Bytes& prk, const std::string& info, size_t length) {
    Bytes okm, t;
    unsigned char counter = 1;
    while (okm.size() < length) {
        Bytes msg(t);
        msg.insert(msg.end(), info.begin(), info.end());
        msg.push_back(counter++);
        t = hmac_sha256(prk, msg.data(), msg.size());
        okm.insert(okm.end(), t.begin(), t.end());
    }
    okm.resize(length);
    return okm;
}

static void append_lp(Bytes& out, const std::string& s) {
    uint32_t n = (uint32_t)s.size();
    out.push_back(n >> 24); out.push_back(n >> 16); out.push_back(n >> 8); out.push_back(n);
    out.insert(out.end(), s.begin(), s.end());
}

struct Keys {
    Bytes aes_key;            // 32 bytes
    uint16_t poly;            // GF polynomial
    Bytes points;             // N distinct non-zero x-coordinates
    ~Keys() { OPENSSL_cleanse(aes_key.data(), aes_key.size()); }
};

static Keys derive_keys(const Bytes& salt, const std::string& c1, const std::string& c2) {
    Bytes ikm;
    append_lp(ikm, c1);
    append_lp(ikm, c2);
    Bytes prk = hkdf_extract(salt, ikm);
    OPENSSL_cleanse(ikm.data(), ikm.size());

    Keys k;
    k.aes_key = hkdf_expand(prk, "ANSX-v2 AES-256-GCM", 32);
    Bytes field = hkdf_expand(prk, "ANSX-v2 FIELD", 1);
    k.poly = PRIMITIVE_POLYS[field[0] & 0x0F];

    // Keyed partial Fisher-Yates over {1..255}: first N entries are the evaluation points.
    Bytes stream = hkdf_expand(prk, "ANSX-v2 GEOMETRY", 2 * N_SHARDS);
    Bytes pool(255);
    for (int i = 0; i < 255; i++) pool[i] = (unsigned char)(i + 1);
    for (int i = 0; i < N_SHARDS; i++) {
        unsigned r = ((unsigned)stream[2 * i] << 8) | stream[2 * i + 1];
        int j = i + (int)(r % (unsigned)(255 - i));
        std::swap(pool[i], pool[j]);
    }
    k.points.assign(pool.begin(), pool.begin() + N_SHARDS);
    OPENSSL_cleanse(prk.data(), prk.size());
    return k;
}

// ─── AES-256-GCM ─────────────────────────────────────────────────────────────
// blob = nonce(12) || ciphertext || tag(16); `aad` is authenticated but not encrypted.
static Bytes gcm_encrypt(const Bytes& plain, const Bytes& key, const Bytes& aad) {
    Bytes blob(GCM_NONCE + plain.size() + GCM_TAG);
    if (RAND_bytes(blob.data(), (int)GCM_NONCE) != 1) throw std::runtime_error("rng");
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int len = 0;
    bool ok = ctx &&
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)GCM_NONCE, nullptr) == 1 &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), blob.data()) == 1 &&
        EVP_EncryptUpdate(ctx, nullptr, &len, aad.data(), (int)aad.size()) == 1;
    size_t off = 0;
    while (ok && off < plain.size()) {
        size_t take = std::min(EVP_CHUNK, plain.size() - off);
        ok = EVP_EncryptUpdate(ctx, blob.data() + GCM_NONCE + off, &len, plain.data() + off, (int)take) == 1;
        off += take;
    }
    int flen = 0;
    ok = ok && EVP_EncryptFinal_ex(ctx, blob.data() + GCM_NONCE + plain.size(), &flen) == 1 &&
         EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int)GCM_TAG, blob.data() + GCM_NONCE + plain.size()) == 1;
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    if (!ok) throw std::runtime_error("gcm encrypt failed");
    return blob;
}

static Bytes gcm_decrypt(const Bytes& blob, const Bytes& key, const Bytes& aad) {
    if (blob.size() < GCM_NONCE + GCM_TAG) throw std::runtime_error("blob too small");
    size_t clen = blob.size() - GCM_NONCE - GCM_TAG;
    Bytes plain(clen);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int len = 0;
    bool ok = ctx &&
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)GCM_NONCE, nullptr) == 1 &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), blob.data()) == 1 &&
        EVP_DecryptUpdate(ctx, nullptr, &len, aad.data(), (int)aad.size()) == 1;
    size_t off = 0;
    while (ok && off < clen) {
        size_t take = std::min(EVP_CHUNK, clen - off);
        ok = EVP_DecryptUpdate(ctx, plain.data() + off, &len, blob.data() + GCM_NONCE + off, (int)take) == 1;
        off += take;
    }
    Bytes tag(blob.end() - GCM_TAG, blob.end());
    ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)GCM_TAG, tag.data()) == 1;
    int flen = 0;
    ok = ok && EVP_DecryptFinal_ex(ctx, plain.data() + clen, &flen) == 1;   // verifies the tag
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        OPENSSL_cleanse(plain.data(), plain.size());
        throw std::runtime_error("authentication failed");
    }
    return plain;
}

// ─── Helpers ─────────────────────────────────────────────────────────────────
static void put_be(Bytes& b, uint64_t v, int nbytes) {
    for (int i = nbytes - 1; i >= 0; i--) b.push_back((unsigned char)(v >> (8 * i)));
}
static uint64_t get_be(const unsigned char* p, int nbytes) {
    uint64_t v = 0;
    for (int i = 0; i < nbytes; i++) v = (v << 8) | p[i];
    return v;
}

// Paths arrive as UTF-8 from Python; u8path keeps non-ASCII names working on Windows.
static fs::path P(const std::string& utf8) { return fs::u8path(utf8); }

#if !defined(_WIN32)
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <unistd.h>
#endif

static void restrict_perms(const fs::path& p, bool dir) {
    std::error_code ec;   // best effort: no-op semantics on filesystems without POSIX modes
    fs::permissions(p, dir ? fs::perms::owner_all : (fs::perms::owner_read | fs::perms::owner_write),
                    fs::perm_options::replace, ec);
}

static bool write_private_file(const std::string& path, const unsigned char* data, size_t len) {
#if !defined(_WIN32)
    int flags = O_WRONLY | O_CREAT | O_TRUNC;
#  ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#  endif
    int fd = ::open(path.c_str(), flags, S_IRUSR | S_IWUSR);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::write(fd, data + off, len - off);
        if (n <= 0) {
            ::close(fd);
            return false;
        }
        off += (size_t)n;
    }
    bool ok = (::close(fd) == 0);
    return ok;
#else
    std::ofstream f(P(path), std::ios::binary | std::ios::trunc);
    if (!f.is_open()) return false;
    if (len) f.write((const char*)data, (std::streamsize)len);
    f.close();
    if (!f) return false;
    restrict_perms(P(path), false);
    return true;
#endif
}

struct PrivateFileWriter {
    std::string path_;
    bool committed_ = false;
#if !defined(_WIN32)
    int fd_ = -1;
#else
    std::ofstream out_;
#endif
    explicit PrivateFileWriter(const std::string& path) : path_(path) {
#if !defined(_WIN32)
        int flags = O_WRONLY | O_CREAT | O_TRUNC;
#  ifdef O_NOFOLLOW
        flags |= O_NOFOLLOW;
#  endif
        fd_ = ::open(path.c_str(), flags, S_IRUSR | S_IWUSR);
#else
        out_.open(P(path), std::ios::binary | std::ios::trunc);
#endif
    }
    bool is_open() const {
#if !defined(_WIN32)
        return fd_ >= 0;
#else
        return out_.is_open();
#endif
    }
    bool write_all(const unsigned char* data, size_t len) {
#if !defined(_WIN32)
        size_t off = 0;
        while (off < len) {
            ssize_t n = ::write(fd_, data + off, len - off);
            if (n <= 0) return false;
            off += (size_t)n;
        }
        return true;
#else
        if (len) out_.write((const char*)data, (std::streamsize)len);
        return (bool)out_;
#endif
    }
    bool finish() {
#if !defined(_WIN32)
        if (fd_ < 0) return false;
        bool ok = (::close(fd_) == 0);
        fd_ = -1;
        committed_ = ok;
        return ok;
#else
        out_.close();
        bool ok = (bool)out_;
        if (ok) restrict_perms(P(path_), false);
        committed_ = ok;
        return ok;
#endif
    }
    ~PrivateFileWriter() {
#if !defined(_WIN32)
        if (fd_ >= 0) ::close(fd_);
#else
        if (out_.is_open()) out_.close();
#endif
        if (!committed_) {
            std::error_code ec;
            fs::remove(P(path_), ec);
        }
    }
};

static Bytes read_file(const std::string& path, uint64_t max_bytes = MAX_PAYLOAD) {
    std::ifstream f(P(path), std::ios::binary | std::ios::ate);
    if (!f.is_open()) throw std::runtime_error("open failed");
    std::streampos pos = f.tellg();
    if (pos < 0) throw std::runtime_error("unseekable input");
    uint64_t size = (uint64_t)pos;
    if (size >= max_bytes) throw std::overflow_error("input too large");
    f.seekg(0, std::ios::beg);
    Bytes buf((size_t)size);
    if (size > 0 && !f.read((char*)buf.data(), (std::streamsize)size)) throw std::runtime_error("read failed");
    return buf;
}

// AAD binds the header fields that decide how the blob is interpreted.
static Bytes make_aad(const Bytes& salt, uint64_t blob_len) {
    Bytes aad = {'A', 'N', 'S', 'X', (unsigned char)ENGINE_VERSION, (unsigned char)K_DATA, (unsigned char)N_SHARDS};
    aad.insert(aad.end(), salt.begin(), salt.end());
    put_be(aad, blob_len, 8);
    return aad;
}

static int do_shatter(const std::string& input_path, const std::string& shard_dir,
                      const std::string& c1, const std::string& c2) {
    Bytes raw;
    ScopedCleanse cleanse_raw{raw};
    try { raw = read_file(input_path, MAX_PAYLOAD); }
    catch (const std::overflow_error&) { return -5; }
    if (raw.size() >= MAX_PAYLOAD) return -5;

    // plaintext = raw_len(8) || zlib(raw)
    uLongf comp_size = compressBound((uLong)raw.size());
    Bytes comp(comp_size);
    ScopedCleanse cleanse_comp{comp};
    if (compress(comp.data(), &comp_size, raw.data(), (uLong)raw.size()) != Z_OK) return -2;
    comp.resize(comp_size);
    Bytes plain;
    ScopedCleanse cleanse_plain{plain};
    put_be(plain, raw.size(), 8);
    plain.insert(plain.end(), comp.begin(), comp.end());
    OPENSSL_cleanse(raw.data(), raw.size());

    Bytes salt(SALT_LEN);
    if (RAND_bytes(salt.data(), (int)SALT_LEN) != 1) return -3;
    Keys keys = derive_keys(salt, c1, c2);

    // blob length is fully determined before encryption, so it can go in the AAD.
    uint64_t blob_len = GCM_NONCE + plain.size() + GCM_TAG;
    Bytes blob;
    try { blob = gcm_encrypt(plain, keys.aes_key, make_aad(salt, blob_len)); }
    catch (...) { return -3; }
    OPENSSL_cleanse(plain.data(), plain.size());

    Bytes padded(blob);
    while (padded.size() % K_DATA != 0) padded.push_back(0);
    size_t chunks = padded.size() / K_DATA;

    GF gf(keys.poly);
    // Vandermonde rows: V[n][k] = x_n^k
    unsigned char V[N_SHARDS][K_DATA];
    for (int n = 0; n < N_SHARDS; n++) {
        unsigned char p = 1;
        for (int k = 0; k < K_DATA; k++) { V[n][k] = p; p = gf.mul(p, keys.points[n]); }
    }
    std::vector<Bytes> shards(N_SHARDS, Bytes(chunks));
    for (size_t c = 0; c < chunks; c++) {
        const unsigned char* coeffs = &padded[c * K_DATA];
        for (int n = 0; n < N_SHARDS; n++) {
            unsigned char acc = 0;
            for (int k = 0; k < K_DATA; k++) acc ^= gf.mul(coeffs[k], V[n][k]);
            shards[n][c] = acc;
        }
    }

    std::error_code ec;
    fs::create_directories(P(shard_dir), ec);
    restrict_perms(P(shard_dir), true);
    // Never leave stale shards from an earlier vault next to the new ones.
    for (auto& e : fs::directory_iterator(P(shard_dir), ec)) {
        std::string name = e.path().filename().string();
        if (name.rfind("fragment_", 0) == 0 && name.size() > 5 && name.substr(name.size() - 5) == ".ansx")
            fs::remove(e.path(), ec);
    }

    for (int i = 0; i < N_SHARDS; i++) {
        Bytes out = {'A', 'N', 'S', 'X', (unsigned char)ENGINE_VERSION, (unsigned char)i,
                     (unsigned char)K_DATA, (unsigned char)N_SHARDS};
        out.insert(out.end(), salt.begin(), salt.end());
        put_be(out, blob_len, 8);
        put_be(out, crc32(0L, shards[i].data(), (uInt)shards[i].size()), 4);
        out.insert(out.end(), shards[i].begin(), shards[i].end());

        std::string path = shard_dir + "/fragment_" + std::to_string(i + 1) + ".ansx";
        if (!write_private_file(path, out.data(), out.size())) return -4;
    }
    return 0;
}

struct ShardFile { int index; Bytes salt; uint64_t blob_len; Bytes data; };

static bool parse_shard(const std::string& path, ShardFile& out) {
    Bytes b;
    try { b = read_file(path); } catch (...) { return false; }
    if (b.size() < HEADER_SIZE) return false;
    if (std::memcmp(b.data(), "ANSX", 4) != 0 || b[4] != ENGINE_VERSION || b[6] != K_DATA || b[7] != N_SHARDS) return false;
    if (b[5] >= N_SHARDS) return false;
    out.index = b[5];
    out.salt.assign(b.begin() + 8, b.begin() + 8 + SALT_LEN);
    out.blob_len = get_be(&b[40], 8);
    uint32_t crc = (uint32_t)get_be(&b[48], 4);
    out.data.assign(b.begin() + HEADER_SIZE, b.end());
    static const uint64_t MAX_BLOB = MAX_PAYLOAD + (MAX_PAYLOAD >> 8) + 1024;
    if (out.blob_len == 0 || out.blob_len > MAX_BLOB) return false;
    if (out.data.size() != (out.blob_len + K_DATA - 1) / K_DATA) return false;
    return crc32(0L, out.data.data(), (uInt)out.data.size()) == crc;
}

static int do_unshatter(const std::string& shard_dir, const std::string& out_file,
                        const std::string& c1, const std::string& c2) {
    // Collect valid shards; group by (salt, blob_len) and use the largest consistent group.
    std::vector<ShardFile> found;
    for (int i = 1; i <= N_SHARDS; i++) {
        std::string p = shard_dir + "/fragment_" + std::to_string(i) + ".ansx";
        if (!fs::exists(P(p))) continue;
        ShardFile s;
        if (parse_shard(p, s)) found.push_back(std::move(s));
    }
    if (found.empty()) return -10;

    std::vector<ShardFile> group;
    for (auto& cand : found) {
        std::vector<ShardFile> g;
        std::vector<bool> seen(N_SHARDS, false);
        for (auto& s : found) {
            if (s.salt == cand.salt && s.blob_len == cand.blob_len && !seen[s.index]) {
                seen[s.index] = true;
                g.push_back(s);
            }
        }
        if (g.size() > group.size()) group = g;
    }
    if ((int)group.size() < K_DATA) return -10;   // not enough intact shards

    const Bytes& salt = group[0].salt;
    uint64_t blob_len = group[0].blob_len;
    Keys keys = derive_keys(salt, c1, c2);
    GF gf(keys.poly);
    const Bytes aad = make_aad(salt, blob_len);
    const size_t chunks = group[0].data.size();
    const size_t M = group.size();

    auto try_subset = [&](const std::vector<int>& sub, Bytes& plain_out) -> int {
        std::vector<Bytes> matrix(K_DATA, Bytes(K_DATA));
        for (int i = 0; i < K_DATA; i++) {
            unsigned char x = keys.points[group[sub[i]].index], p = 1;
            for (int j = 0; j < K_DATA; j++) { matrix[i][j] = p; p = gf.mul(p, x); }
        }
        try { invert_matrix(gf, matrix, K_DATA); } catch (...) { return -14; }

        Bytes padded(chunks * K_DATA);
        ScopedCleanse cleanse_padded{padded};
        for (size_t c = 0; c < chunks; c++) {
            unsigned char y[K_DATA];
            for (int i = 0; i < K_DATA; i++) y[i] = group[sub[i]].data[c];
            for (int r = 0; r < K_DATA; r++) {
                unsigned char v = 0;
                for (int col = 0; col < K_DATA; col++) v ^= gf.mul(matrix[r][col], y[col]);
                padded[c * K_DATA + r] = v;
            }
        }
        padded.resize(blob_len);
        try {
            plain_out = gcm_decrypt(padded, keys.aes_key, aad);
            return 0;
        } catch (...) {
            return -11;
        }
    };

    // Fast path: try the first K_DATA intact shards.
    Bytes plain;
    ScopedCleanse cleanse_plain{plain};
    std::vector<int> first_sub(K_DATA);
    for (int i = 0; i < K_DATA; i++) first_sub[i] = i;
    int rc = try_subset(first_sub, plain);

    // Byzantine CRC32 shard recovery: if > K_DATA shards exist and one of the first K_DATA had its
    // data AND CRC32 maliciously altered, probe alternate K_DATA-subsets using fast polynomial
    // consistency on the leading chunks (instant rejection on wrong key) before full RS+GCM decode.
    if (rc != 0 && M > (size_t)K_DATA) {
        std::vector<bool> mask(M, false);
        std::fill(mask.begin(), mask.begin() + K_DATA, true);
        size_t check_chunks = std::min<size_t>(chunks, 8);
        size_t full_decode_budget = 64ULL * 1024ULL * 1024ULL;
        size_t decoded_bytes = 0;
        bool first_iter = true;

        // Pass 1: subsets confirmed consistent by >= 1 extra shard on leading chunks (handles 1..3 Byzantine shards in O(us) on wrong key)
        // Pass 2 (bounded): remaining subsets for small blobs (handles all 4 Byzantine shards when exactly 8 intact remain)
        for (int pass = 0; pass < 2 && rc != 0; pass++) {
            if (pass == 1 && blob_len > 2ULL * 1024ULL * 1024ULL) break;
            std::fill(mask.begin(), mask.end(), false);
            std::fill(mask.begin(), mask.begin() + K_DATA, true);
            first_iter = true;
            do {
                if (first_iter) { first_iter = false; continue; }
                std::vector<int> sub;
                sub.reserve(K_DATA);
                for (size_t idx = 0; idx < M; idx++) if (mask[idx]) sub.push_back((int)idx);

                if (pass == 0) {
                    std::vector<Bytes> matrix(K_DATA, Bytes(K_DATA));
                    for (int i = 0; i < K_DATA; i++) {
                        unsigned char x = keys.points[group[sub[i]].index], p = 1;
                        for (int j = 0; j < K_DATA; j++) { matrix[i][j] = p; p = gf.mul(p, x); }
                    }
                    try { invert_matrix(gf, matrix, K_DATA); } catch (...) { continue; }
                    bool agreed = false;
                    for (size_t extra = 0; extra < M && !agreed; extra++) {
                        if (mask[extra]) continue;
                        unsigned char xe = keys.points[group[extra].index];
                        unsigned char ve[K_DATA];
                        unsigned char p = 1;
                        for (int k = 0; k < K_DATA; k++) { ve[k] = p; p = gf.mul(p, xe); }
                        bool all_match = true;
                        for (size_t c = 0; c < check_chunks; c++) {
                            unsigned char y[K_DATA];
                            for (int i = 0; i < K_DATA; i++) y[i] = group[sub[i]].data[c];
                            unsigned char pred = 0;
                            for (int r = 0; r < K_DATA; r++) {
                                unsigned char coeff = 0;
                                for (int col = 0; col < K_DATA; col++) coeff ^= gf.mul(matrix[r][col], y[col]);
                                pred ^= gf.mul(coeff, ve[r]);
                            }
                            if (pred != group[extra].data[c]) { all_match = false; break; }
                        }
                        if (all_match) agreed = true;
                    }
                    if (!agreed) continue;
                } else {
                    if (decoded_bytes + blob_len > full_decode_budget) break;
                    decoded_bytes += (size_t)blob_len;
                }

                int sub_rc = try_subset(sub, plain);
                if (sub_rc == 0) { rc = 0; break; }
            } while (std::prev_permutation(mask.begin(), mask.end()));
        }
    }
    if (rc != 0) return rc;   // wrong key OR tampered/corrupt data

    if (plain.size() < 8) return -12;
    uint64_t raw_len = get_be(plain.data(), 8);
    if (raw_len >= MAX_PAYLOAD) return -12;

    // Stream zlib inflate directly to disk so large/bomb payloads never allocate raw_len in RAM.
    PrivateFileWriter writer(out_file);
    if (!writer.is_open()) return -13;

    z_stream zs{};
    zs.next_in = plain.data() + 8;
    zs.avail_in = (uInt)(plain.size() - 8);
    if (inflateInit(&zs) != Z_OK) return -12;
    unsigned char chunk[65536];
    uint64_t written = 0;
    int zret = Z_OK;
    while (true) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        zret = inflate(&zs, Z_NO_FLUSH);
        size_t have = sizeof(chunk) - zs.avail_out;
        if (have > 0) {
            if (written + have > raw_len) {
                inflateEnd(&zs);
                OPENSSL_cleanse(chunk, sizeof(chunk));
                return -12;
            }
            if (!writer.write_all(chunk, have)) {
                inflateEnd(&zs);
                OPENSSL_cleanse(chunk, sizeof(chunk));
                return -13;
            }
            written += have;
        }
        if (zret == Z_STREAM_END) break;
        if (zret != Z_OK) {
            inflateEnd(&zs);
            OPENSSL_cleanse(chunk, sizeof(chunk));
            return -12;
        }
    }
    uInt trailing = zs.avail_in;
    inflateEnd(&zs);
    OPENSSL_cleanse(chunk, sizeof(chunk));
    if (written != raw_len || trailing != 0) return -12;
    if (!writer.finish()) return -13;
    return 0;
}

// ─── C API ───────────────────────────────────────────────────────────────────
// Return codes: 0 ok; -1 unreadable input; -2 compress; -3 crypto; -4 shard write;
// -5 input too large; -10 fewer than K intact shards; -11 authentication failed
// (wrong key or tampered data); -12 corrupt payload; -13 output write; -14 singular; -99 other.
ANSX_API int ansx_engine_version() { return ENGINE_VERSION; }

ANSX_API int run_shatter_engine_to(const char* input_path, const char* out_dir, const char* key, const char* second_factor) {
    if (!input_path || !out_dir) return -1;
    try {
        return do_shatter(input_path, out_dir, key ? key : "", second_factor ? second_factor : "");
    } catch (const std::exception& e) {
        std::cerr << "[shatter] " << e.what() << std::endl;
        return -1;
    } catch (...) { return -99; }
}

ANSX_API int unshatter_engine(const char* shard_dir, const char* out_file, const char* key, const char* second_factor) {
    if (!shard_dir || !out_file) return -10;
    try {
        return do_unshatter(shard_dir, out_file, key ? key : "", second_factor ? second_factor : "");
    } catch (...) { return -99; }
}

// ─── NIST FIPS 203 ML-KEM-768 Post-Quantum KEM (OpenSSL >= 3.5) ──────────────
// Raw key/ciphertext sizes fixed by FIPS 203: pub=1184, priv=2400, ct=1088, ss=32.
ANSX_API int ansx_pq_available() {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    EVP_PKEY* test = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-768");
    if (!test) return 0;
    EVP_PKEY_free(test);
    return 1;
#else
    return 0;
#endif
}

ANSX_API int ansx_mlkem768_keygen(unsigned char* pub_out, unsigned char* priv_out) {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    if (!pub_out || !priv_out) return -1;
    EVP_PKEY* kp = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-768");
    if (!kp) return -2;
    size_t publen = 1184, privlen = 2400;
    bool ok = (EVP_PKEY_get_raw_public_key(kp, pub_out, &publen) == 1 && publen == 1184 &&
               EVP_PKEY_get_raw_private_key(kp, priv_out, &privlen) == 1 && privlen == 2400);
    EVP_PKEY_free(kp);
    if (!ok) {
        OPENSSL_cleanse(priv_out, 2400);
        return -3;
    }
    return 0;
#else
    (void)pub_out; (void)priv_out;
    return -99;
#endif
}

ANSX_API int ansx_mlkem768_encaps(const unsigned char* pub, unsigned char* ct_out, unsigned char* ss_out) {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    if (!pub || !ct_out || !ss_out) return -1;
    EVP_PKEY* pk = EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-768", nullptr, pub, 1184);
    if (!pk) return -2;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pk, nullptr);
    size_t ctlen = 1088, sslen = 32;
    bool ok = ctx &&
        EVP_PKEY_encapsulate_init(ctx, nullptr) == 1 &&
        EVP_PKEY_encapsulate(ctx, ct_out, &ctlen, ss_out, &sslen) == 1 &&
        ctlen == 1088 && sslen == 32;
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pk);
    if (!ok) {
        OPENSSL_cleanse(ss_out, 32);
        return -3;
    }
    return 0;
#else
    (void)pub; (void)ct_out; (void)ss_out;
    return -99;
#endif
}

ANSX_API int ansx_mlkem768_decaps(const unsigned char* priv, const unsigned char* ct, unsigned char* ss_out) {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    if (!priv || !ct || !ss_out) return -1;
    EVP_PKEY* sk = EVP_PKEY_new_raw_private_key_ex(nullptr, "ML-KEM-768", nullptr, priv, 2400);
    if (!sk) return -2;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, sk, nullptr);
    size_t sslen = 32;
    bool ok = ctx &&
        EVP_PKEY_decapsulate_init(ctx, nullptr) == 1 &&
        EVP_PKEY_decapsulate(ctx, ss_out, &sslen, ct, 1088) == 1 &&
        sslen == 32;
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(sk);
    if (!ok) {
        OPENSSL_cleanse(ss_out, 32);
        return -3;
    }
    return 0;
#else
    (void)priv; (void)ct; (void)ss_out;
    return -99;
#endif
}

// ─── NIST FIPS 204 ML-DSA-65 Post-Quantum Signatures (OpenSSL >= 3.5) ────────
// Raw sizes fixed by FIPS 204: pub=1952, priv=4032, sig=3309.
ANSX_API int ansx_pq_sig_available() {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    EVP_PKEY* test = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65");
    if (!test) return 0;
    EVP_PKEY_free(test);
    return 1;
#else
    return 0;
#endif
}

ANSX_API int ansx_mldsa65_keygen(unsigned char* pub_out, unsigned char* priv_out) {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    if (!pub_out || !priv_out) return -1;
    EVP_PKEY* kp = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65");
    if (!kp) return -2;
    size_t publen = 1952, privlen = 4032;
    bool ok = (EVP_PKEY_get_raw_public_key(kp, pub_out, &publen) == 1 && publen == 1952 &&
               EVP_PKEY_get_raw_private_key(kp, priv_out, &privlen) == 1 && privlen == 4032);
    EVP_PKEY_free(kp);
    if (!ok) {
        OPENSSL_cleanse(priv_out, 4032);
        return -3;
    }
    return 0;
#else
    (void)pub_out; (void)priv_out;
    return -99;
#endif
}

ANSX_API int ansx_mldsa65_sign(const unsigned char* priv, const unsigned char* msg, size_t msg_len,
                               unsigned char* sig_out, size_t* sig_len_out) {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    if (!priv || !sig_out || !sig_len_out || (!msg && msg_len > 0)) return -1;
    EVP_PKEY* sk = EVP_PKEY_new_raw_private_key_ex(nullptr, "ML-DSA-65", nullptr, priv, 4032);
    if (!sk) return -2;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    size_t siglen = *sig_len_out;
    bool ok = ctx &&
        EVP_DigestSignInit_ex(ctx, nullptr, nullptr, nullptr, nullptr, sk, nullptr) == 1 &&
        EVP_DigestSign(ctx, sig_out, &siglen, msg, msg_len) == 1;
    if (ctx) EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(sk);
    if (!ok) {
        OPENSSL_cleanse(sig_out, *sig_len_out);
        return -3;
    }
    *sig_len_out = siglen;
    return 0;
#else
    (void)priv; (void)msg; (void)msg_len; (void)sig_out; (void)sig_len_out;
    return -99;
#endif
}

ANSX_API int ansx_mldsa65_verify(const unsigned char* pub, const unsigned char* msg, size_t msg_len,
                                 const unsigned char* sig, size_t sig_len) {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    if (!pub || !sig || sig_len == 0 || (!msg && msg_len > 0)) return -1;
    EVP_PKEY* pk = EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-65", nullptr, pub, 1952);
    if (!pk) return -2;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    int verified = (ctx &&
        EVP_DigestVerifyInit_ex(ctx, nullptr, nullptr, nullptr, nullptr, pk, nullptr) == 1 &&
        EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len) == 1) ? 1 : 0;
    if (ctx) EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pk);
    return verified;
#else
    (void)pub; (void)msg; (void)msg_len; (void)sig; (void)sig_len;
    return -99;
#endif
}

// ─── Native mlock()/VirtualLock()-Backed Key Custody & Secure Zeroization ────
#include <map>
#include <mutex>
#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <sys/mman.h>
#endif

namespace {
struct LockedSecret {
    unsigned char* ptr = nullptr;
    size_t len = 0;
    bool locked = false;

    LockedSecret() = default;
    LockedSecret(const unsigned char* src, size_t n) : len(n) {
        if (n == 0) return;
        ptr = new unsigned char[n];
        std::memcpy(ptr, src, n);
#if defined(_WIN32)
        locked = (VirtualLock(ptr, n) != 0);
#else
        locked = (mlock(ptr, n) == 0);
#endif
    }
    LockedSecret(const LockedSecret&) = delete;
    LockedSecret& operator=(const LockedSecret&) = delete;
    LockedSecret(LockedSecret&& o) noexcept : ptr(o.ptr), len(o.len), locked(o.locked) {
        o.ptr = nullptr; o.len = 0; o.locked = false;
    }
    LockedSecret& operator=(LockedSecret&& o) noexcept {
        if (this != &o) {
            clear();
            ptr = o.ptr; len = o.len; locked = o.locked;
            o.ptr = nullptr; o.len = 0; o.locked = false;
        }
        return *this;
    }
    void clear() {
        if (ptr) {
            OPENSSL_cleanse(ptr, len);
#if defined(_WIN32)
            if (locked) VirtualUnlock(ptr, len);
#else
            if (locked) munlock(ptr, len);
#endif
            delete[] ptr;
            ptr = nullptr;
            len = 0;
            locked = false;
        }
    }
    ~LockedSecret() { clear(); }
};

std::mutex g_kv_mu;
std::map<std::string, LockedSecret> g_kv_store;
}  // namespace

ANSX_API void ansx_secure_wipe(void* buf, size_t len) {
    if (buf && len > 0) OPENSSL_cleanse(buf, len);
}

ANSX_API int ansx_kv_store(const char* slot, const unsigned char* data, size_t len) {
    constexpr size_t MAX_KV_SLOTS = 64;
    constexpr size_t MAX_SLOT_NAME = 256;
    if (!slot || (!data && len > 0) || len > (1U << 20)) return -1;
    size_t slen = std::strlen(slot);
    if (slen == 0 || slen > MAX_SLOT_NAME) return -1;
    try {
        std::lock_guard<std::mutex> lk(g_kv_mu);
        std::string key(slot, slen);
        if (g_kv_store.find(key) == g_kv_store.end() && g_kv_store.size() >= MAX_KV_SLOTS) {
            return -2;
        }
        LockedSecret sec(data, len);
        int is_locked = sec.locked ? 1 : 0;
        g_kv_store[std::move(key)] = std::move(sec);
        return is_locked;
    } catch (...) {
        return -99;
    }
}

ANSX_API int ansx_kv_size(const char* slot) {
    if (!slot) return -1;
    std::lock_guard<std::mutex> lk(g_kv_mu);
    auto it = g_kv_store.find(std::string(slot));
    if (it == g_kv_store.end()) return -1;
    return (int)it->second.len;
}

ANSX_API int ansx_kv_read(const char* slot, unsigned char* out, size_t max_len) {
    if (!slot || !out) return -1;
    std::lock_guard<std::mutex> lk(g_kv_mu);
    auto it = g_kv_store.find(std::string(slot));
    if (it == g_kv_store.end()) return -1;
    if (it->second.len > max_len) return -2;
    if (it->second.len > 0) std::memcpy(out, it->second.ptr, it->second.len);
    return (int)it->second.len;
}

ANSX_API void ansx_kv_wipe(const char* slot) {
    if (!slot) return;
    std::lock_guard<std::mutex> lk(g_kv_mu);
    auto it = g_kv_store.find(std::string(slot));
    if (it != g_kv_store.end()) {
        it->second.clear();
        g_kv_store.erase(it);
    }
}

ANSX_API void ansx_kv_wipe_all() {
    std::lock_guard<std::mutex> lk(g_kv_mu);
    for (auto& kv : g_kv_store) kv.second.clear();
    g_kv_store.clear();
}
