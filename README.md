# AI-Assisted Public-Key Cryptography Labs

Three small projects prepared as a transparent portfolio for cryptography / communication-security research-institute applications.

| Project | Main idea | What it demonstrates |
|---|---|---|
| `sm2-signature-lab` | Pure-Python educational SM2 signature | curve arithmetic, ZA, sign/verify, tamper tests |
| `ecdh-secure-channel-lab` | P-256 ECDH + HKDF + AES-GCM | public-key key agreement, AEAD, negative tests |
| `signcryption-benchmark-lab` | X25519 + HKDF + AES-GCM + Ed25519 | KEM-DEM-style composition, context binding, benchmark CSV |

## Transparency

All three projects are **AI-assisted**. See [`AI_DISCLOSURE.md`](AI_DISCLOSURE.md). My strongest contribution is cryptographic/mathematical reasoning, test design, validation, and result interpretation; my independent coding ability is currently foundational and improving.

## Why this portfolio is intentionally small

The goal is not to create large applications. The goal is to make the cryptographic reasoning, failure cases, and benchmark assumptions easy for an interviewer to inspect in a few minutes.
