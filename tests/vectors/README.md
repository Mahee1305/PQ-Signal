# Official test vectors

Each file is a subset of an official source, copied unchanged (hex strings exactly as published).

| File | Source | Selection |
|---|---|---|
| `rfc7748_x25519.json` | RFC 7748, sections 5.2 and 6.1 | both single-step X25519 vectors and the Alice/Bob example |
| `rfc8032_ed25519.json` | RFC 8032, section 7.1 | Ed25519 tests 1, 2 and 3 |
| `rfc5869_hkdf_sha256.json` | RFC 5869, appendix A | test cases 1–3 (the RFC has no SHA-512 cases) |
| `wycheproof_hkdf_sha512.json` | Wycheproof `hkdf_sha512_test.json` (C2SP/wycheproof) | first 40 valid cases |
| `rfc4231_hmac_sha512.json` | RFC 4231, section 4 | HMAC-SHA-512 results of cases 1–4, 6, 7 (case 5 is a truncated output) |
| `nist_gcm_encrypt256.json` | NIST CAVP `gcmEncryptExtIV256.rsp` | 96-bit IV, 128-bit tag; one case per plaintext/AAD length combination |
| `nist_gcm_decrypt256.json` | NIST CAVP `gcmDecrypt256.rsp` | 96-bit IV, 128-bit tag; includes FAIL cases |
| `wycheproof_aes256_gcm.json` | Wycheproof `aes_gcm_test.json` | all cases with a 256-bit key, 96-bit IV, 128-bit tag |
| `acvp_ml_kem_keygen.json` | NIST ACVP-Server `ML-KEM-keyGen-FIPS203` | 5 cases each for ML-KEM-768 and ML-KEM-1024 |
| `acvp_ml_kem_decaps.json` | NIST ACVP-Server `ML-KEM-encapDecap-FIPS203` | decapsulation cases (valid and modified ciphertexts), plus encapsulation cases used as decapsulation checks |
| `acvp_ml_kem_ek_check.json` | NIST ACVP-Server `ML-KEM-encapDecap-FIPS203` | all `encapsulationKeyCheck` cases for ML-KEM-768 and ML-KEM-1024 |
| `acvp_ml_dsa_87_sigver.json` | NIST ACVP-Server `ML-DSA-sigVer-FIPS204` | all ML-DSA-87 cases with the external, pure interface |
