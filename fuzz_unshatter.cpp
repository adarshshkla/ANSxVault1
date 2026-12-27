// fuzz_unshatter.cpp — AddressSanitizer + UndefinedBehaviorSanitizer fuzz harness for shatter_engine.cpp.
// Exercises unshatter_engine, ML-KEM-768, ML-DSA-65, and mlock key custody under thousands of
// adversarial, malformed, truncated, and bit-flipped inputs to prove memory safety.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <vector>
#include <zlib.h>

namespace fs = std::filesystem;

extern "C" {
int ansx_engine_version();
int run_shatter_engine_to(const char* input_path, const char* out_dir, const char* key, const char* second_factor);
int unshatter_engine(const char* shard_dir, const char* out_file, const char* key, const char* second_factor);
int ansx_pq_available();
int ansx_mlkem768_keygen(unsigned char* pub_out, unsigned char* priv_out);
int ansx_mlkem768_encaps(const unsigned char* pub, unsigned char* ct_out, unsigned char* ss_out);
int ansx_mlkem768_decaps(const unsigned char* priv, const unsigned char* ct, unsigned char* ss_out);
int ansx_pq_sig_available();
int ansx_mldsa65_keygen(unsigned char* pub_out, unsigned char* priv_out);
int ansx_mldsa65_sign(const unsigned char* priv, const unsigned char* msg, size_t msg_len,
                      unsigned char* sig_out, size_t* sig_len_out);
int ansx_mldsa65_verify(const unsigned char* pub, const unsigned char* msg, size_t msg_len,
                        const unsigned char* sig, size_t sig_len);
int ansx_kv_store(const char* slot, const unsigned char* data, size_t len);
int ansx_kv_read(const char* slot, unsigned char* out, size_t max_len);
void ansx_kv_wipe(const char* slot);
void ansx_kv_wipe_all();
}

static std::vector<unsigned char> read_bytes(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::vector<unsigned char>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

static void write_bytes(const fs::path& p, const std::vector<unsigned char>& b) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    if (!b.empty()) out.write(reinterpret_cast<const char*>(b.data()), (std::streamsize)b.size());
}

int main(int argc, char** argv) {
    int iterations = (argc > 1) ? std::atoi(argv[1]) : 2000;
    if (iterations < 100) iterations = 100;

    fs::path root = fs::temp_directory_path() / ("ansx_fuzz_" + std::to_string(std::random_device{}()));
    fs::path seed_in = root / "seed.bin";
    fs::path seed_shards = root / "seed_shards";
    fs::path mut_shards = root / "mut_shards";
    fs::path out_file = root / "out.bin";
    fs::create_directories(seed_shards);
    fs::create_directories(mut_shards);

    std::mt19937_64 rng(0xA15CF022ULL);
    std::vector<unsigned char> sample(4096);
    for (auto& b : sample) b = (unsigned char)(rng() & 0xFF);
    write_bytes(seed_in, sample);

    const std::string key = "fuzz-test-key-0123456789abcdef0123456789abcdef";
    if (run_shatter_engine_to(seed_in.c_str(), seed_shards.c_str(), key.c_str(), "") != 0) {
        std::fprintf(stderr, "Baseline shatter failed\n");
        return 1;
    }
    if (unshatter_engine(seed_shards.c_str(), out_file.c_str(), key.c_str(), "") != 0 ||
        read_bytes(out_file) != sample) {
        std::fprintf(stderr, "Baseline unshatter roundtrip failed\n");
        return 2;
    }
    fs::remove(out_file);

    // Load baseline 12 shards into memory
    std::vector<std::vector<unsigned char>> base(12);
    for (int i = 0; i < 12; i++) {
        base[i] = read_bytes(seed_shards / ("fragment_" + std::to_string(i + 1) + ".ansx"));
    }

    int rejected = 0;
    for (int it = 0; it < iterations; it++) {
        for (auto& e : fs::directory_iterator(mut_shards)) fs::remove_all(e.path());
        fs::remove(out_file);

        int mode = it % 8;
        if (mode == 0) {
            // Pure random garbage shards of random lengths
            int n = (int)(rng() % 14);
            for (int i = 0; i < n; i++) {
                std::vector<unsigned char> g((size_t)(rng() % 300));
                for (auto& b : g) b = (unsigned char)(rng() & 0xFF);
                write_bytes(mut_shards / ("fragment_" + std::to_string(i + 1) + ".ansx"), g);
            }
        } else if (mode == 1) {
            // Valid headers with mutated K, N, version, index, or huge blob_len + recomputed CRC
            for (int i = 0; i < 12; i++) {
                auto s = base[i];
                s[4 + (rng() % 4)] = (unsigned char)(rng() & 0xFF);
                if (rng() % 2 == 0) {
                    uint64_t bogus_len = (rng() % 2 == 0) ? 0xFFFFFFFFFFFFFFFFULL : (1ULL << 32) + 123;
                    for (int k = 0; k < 8; k++) s[40 + k] = (unsigned char)(bogus_len >> (8 * (7 - k)));
                }
                if (s.size() > 52) {
                    uLong c = crc32(0L, s.data() + 52, (uInt)(s.size() - 52));
                    s[48] = (c >> 24) & 0xFF; s[49] = (c >> 16) & 0xFF;
                    s[50] = (c >> 8) & 0xFF;  s[51] = c & 0xFF;
                }
                write_bytes(mut_shards / ("fragment_" + std::to_string(i + 1) + ".ansx"), s);
            }
        } else if (mode == 2) {
            // Truncated shards at random offsets around header/payload boundary
            for (int i = 0; i < 12; i++) {
                auto s = base[i];
                size_t cut = (size_t)(rng() % (s.size() + 1));
                s.resize(cut);
                write_bytes(mut_shards / ("fragment_" + std::to_string(i + 1) + ".ansx"), s);
            }
        } else if (mode == 3) {
            // Duplicate shard indices (all claiming index 0) -> tests singular / dedup handling
            for (int i = 0; i < 10; i++) {
                auto s = base[0];
                write_bytes(mut_shards / ("fragment_" + std::to_string(i + 1) + ".ansx"), s);
            }
        } else if (mode == 4) {
            // Bit-flipped payload with VALID recomputed CRC32 across all shards -> tests GCM tag rejection
            for (int i = 0; i < 12; i++) {
                auto s = base[i];
                if (s.size() > 52) {
                    s[52 + (rng() % (s.size() - 52))] ^= (unsigned char)(1 + (rng() % 255));
                    uLong c = crc32(0L, s.data() + 52, (uInt)(s.size() - 52));
                    s[48] = (c >> 24) & 0xFF; s[49] = (c >> 16) & 0xFF;
                    s[50] = (c >> 8) & 0xFF;  s[51] = c & 0xFF;
                }
                write_bytes(mut_shards / ("fragment_" + std::to_string(i + 1) + ".ansx"), s);
            }
        } else if (mode == 5) {
            // Mismatched salts across shards
            for (int i = 0; i < 12; i++) {
                auto s = base[i];
                s[8 + (rng() % 32)] ^= (unsigned char)(i + 1);
                write_bytes(mut_shards / ("fragment_" + std::to_string(i + 1) + ".ansx"), s);
            }
        } else if (mode == 6) {
            // Valid shards with wrong key / empty key / huge key
            for (int i = 0; i < 8; i++) {
                write_bytes(mut_shards / ("fragment_" + std::to_string(i + 1) + ".ansx"), base[i]);
            }
            std::string bad_k = (rng() % 2 == 0) ? "" : std::string(1024, 'A');
            int rc = unshatter_engine(mut_shards.c_str(), out_file.c_str(), bad_k.c_str(), "extra");
            if (rc == 0) {
                std::fprintf(stderr, "Wrong key unexpectedly succeeded on iter %d!\n", it);
                return 3;
            }
            rejected++;
            continue;
        } else {
            // Mismatched shard payload lengths across shards with valid CRCs
            for (int i = 0; i < 12; i++) {
                auto s = base[i];
                if (i % 2 == 0 && s.size() > 60) {
                    s.resize(s.size() - (1 + (rng() % 8)));
                    uLong c = crc32(0L, s.data() + 52, (uInt)(s.size() - 52));
                    s[48] = (c >> 24) & 0xFF; s[49] = (c >> 16) & 0xFF;
                    s[50] = (c >> 8) & 0xFF;  s[51] = c & 0xFF;
                }
                write_bytes(mut_shards / ("fragment_" + std::to_string(i + 1) + ".ansx"), s);
            }
        }

        int rc = unshatter_engine(mut_shards.c_str(), out_file.c_str(), key.c_str(), "");
        if (rc != 0) rejected++;
        if (rc == 0 && read_bytes(out_file) != sample) {
            std::fprintf(stderr, "Corrupted output accepted on iter %d (mode=%d)!\n", it, mode);
            return 4;
        }
    }

    // Exercise PQ KEM + PQ Signatures + mlock KV store under ASan/UBSan as well
    if (ansx_pq_available() == 1) {
        std::vector<unsigned char> pub(1184), priv(2400), ct(1088), ss1(32), ss2(32);
        if (ansx_mlkem768_keygen(pub.data(), priv.data()) != 0 ||
            ansx_mlkem768_encaps(pub.data(), ct.data(), ss1.data()) != 0 ||
            ansx_mlkem768_decaps(priv.data(), ct.data(), ss2.data()) != 0 ||
            ss1 != ss2) {
            std::fprintf(stderr, "ML-KEM-768 ASan check failed\n");
            return 5;
        }
    }
    if (ansx_pq_sig_available() == 1) {
        std::vector<unsigned char> pub(1952), priv(4032), sig(3309);
        size_t slen = sig.size();
        const unsigned char msg[] = "ASan ML-DSA-65 verify test";
        if (ansx_mldsa65_keygen(pub.data(), priv.data()) != 0 ||
            ansx_mldsa65_sign(priv.data(), msg, sizeof(msg), sig.data(), &slen) != 0 ||
            ansx_mldsa65_verify(pub.data(), msg, sizeof(msg), sig.data(), slen) != 1) {
            std::fprintf(stderr, "ML-DSA-65 ASan check failed\n");
            return 6;
        }
        sig[0] ^= 0xFF;
        if (ansx_mldsa65_verify(pub.data(), msg, sizeof(msg), sig.data(), slen) != 0) {
            std::fprintf(stderr, "Tampered ML-DSA-65 signature accepted!\n");
            return 7;
        }
    }
    // Exercise NULL-pointer C ABI bounds and mlock KV store slot cap under ASan/UBSan
    if (run_shatter_engine_to(nullptr, seed_shards.c_str(), key.c_str(), "") >= 0 ||
        run_shatter_engine_to(seed_in.c_str(), nullptr, key.c_str(), "") >= 0 ||
        unshatter_engine(nullptr, out_file.c_str(), key.c_str(), "") >= 0 ||
        unshatter_engine(seed_shards.c_str(), nullptr, key.c_str(), "") >= 0) {
        std::fprintf(stderr, "NULL C ABI pointer check failed\n");
        return 10;
    }
    const unsigned char secret[] = "top-secret-mlocked-material";
    std::vector<unsigned char> outbuf(sizeof(secret));
    if (ansx_kv_store("fuzz_slot", secret, sizeof(secret)) < 0 ||
        ansx_kv_read("fuzz_slot", outbuf.data(), outbuf.size()) != (int)sizeof(secret) ||
        std::memcmp(secret, outbuf.data(), sizeof(secret)) != 0) {
        std::fprintf(stderr, "mlock KV store ASan check failed\n");
        return 8;
    }
    ansx_kv_wipe_all();
    if (ansx_kv_read("fuzz_slot", outbuf.data(), outbuf.size()) >= 0) {
        std::fprintf(stderr, "mlock KV wipe failed\n");
        return 9;
    }
    for (int i = 0; i < 64; i++) {
        std::string sname = "cap_" + std::to_string(i);
        if (ansx_kv_store(sname.c_str(), secret, sizeof(secret)) < 0) {
            std::fprintf(stderr, "mlock KV store failed below cap at %d\n", i);
            return 11;
        }
    }
    if (ansx_kv_store("cap_overflow", secret, sizeof(secret)) >= 0) {
        std::fprintf(stderr, "mlock KV store exceeded 64-slot cap!\n");
        return 12;
    }
    ansx_kv_wipe_all();

    fs::remove_all(root);
    std::printf("FUZZ PASS: %d adversarial iterations (%d rejected cleanly), 0 ASan/UBSan errors.\n",
                iterations, rejected);
    return 0;
}
