# Post-Quantum Signing Keys

Use the corresponding `CPublicKeySetting` alternative to generate keys and certificate requests.
For example, `CPublicKeySettings_MlDsa_87{}` selects `EPublicKeyType::mc_MlDsa_87`.

| Algorithm | `EPublicKeyType` | NIST category | What the algorithm signs |
| --- | --- | --- | --- |
| ML-DSA-44 | `mc_MlDsa_44` | 2 | Whole message |
| ML-DSA-65 | `mc_MlDsa_65` | 3 | Whole message |
| ML-DSA-87 | `mc_MlDsa_87` | 5 | Whole message |
| SLH-DSA-SHA2-128s | `mc_SlhDsa_Sha2_128s` | 1 | Whole message |
| SLH-DSA-SHA2-128s with SHA-256 | `mc_SlhDsa_Sha2_128s_WithSha256` | 1 | SHA-256 digest |
| SLH-DSA-SHAKE-256f | `mc_SlhDsa_Shake_256f` | 5 | Whole message |

Pass the original message to `CPublicCrypto::fs_SignMessage` and `CPublicCrypto::fs_VerifySignature`
for all six variants. The key type determines whether BoringSSL first computes a SHA-256 digest.

When client or server authentication is required, `CCertificate::fs_VerifyCertificateChain`
recognizes all six leaf key types as capable of signing. The certificate must still satisfy the
requested purpose, key usage and any restrictions in `CCertificateVerifyOptions`.
