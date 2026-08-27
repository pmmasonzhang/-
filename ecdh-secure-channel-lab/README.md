# ecdh-secure-channel-lab

A compact **ECIES-like secure-envelope demo** built from P-256 ECDH, HKDF-SHA256, and AES-256-GCM. It is designed to show how public-key key agreement and authenticated symmetric encryption fit together.

## AI-assisted development disclosure

This project was developed with **AI coding assistance (ChatGPT/Codex-style tools)**. I defined the cryptographic flow and threat checks, reviewed how ECDH/HKDF/AEAD are composed, executed the tests, and interpreted the results. **My independent coding ability is currently foundational and improving**; I mainly use AI to accelerate implementation while I focus on cryptographic correctness, testing, and analysis.

## Protocol sketch

1. Sender creates an ephemeral P-256 key pair.
2. Sender performs ECDH with the recipient public key.
3. HKDF-SHA256 derives a 256-bit AES key from the shared secret.
4. AES-GCM encrypts and authenticates the plaintext and optional AAD.
5. Recipient reconstructs the same shared secret and decrypts.

## Negative tests

The test suite checks ciphertext tampering, wrong-recipient keys, and AAD mismatch.

```bash
pip install -r requirements.txt
PYTHONPATH=. pytest -q
PYTHONPATH=. python demo.py
```

## Security limitations

Educational use only. This is an **ECIES-like composition**, not a claim of implementing a specific standardized ECIES profile. Production systems require a reviewed protocol profile, key lifecycle rules, serialization, replay protection where relevant, and application-specific identity binding.
