# sm2-signature-lab

A small **educational SM2 digital-signature lab** written in pure Python so the elliptic-curve arithmetic, `ZA`, signing equation, verification equation, and negative tests are easy to inspect.

## AI-assisted development disclosure

This project was developed with **AI coding assistance (ChatGPT/Codex-style tools)**. I defined the cryptographic learning goals, checked the SM2 equations and security assumptions, executed the tests, reviewed failures, and interpreted the results. **My independent coding ability is currently foundational and is still improving**; I can read, modify, test, and debug Python experiment code with AI assistance.

This disclosure is intentional: the repository is evidence of my cryptography understanding and verification workflow, not a claim that I independently authored every line of code.

## What it demonstrates

- SM2 recommended curve parameters and point arithmetic
- Public-key derivation from a private scalar
- `ZA = SM3(ENTL || ID || a || b || Gx || Gy || Px || Py)`
- SM2 signing and verification equations
- Negative tests for changed messages and signatures

## Run

```bash
PYTHONPATH=. python demo.py
PYTHONPATH=. pytest -q
```

## Security limitations

**Educational use only.** This implementation is not constant-time, not hardened against side channels or fault attacks, and has not been tested for interoperability or GM/T / GB compliance. The optional fixed nonce parameter exists only for deterministic tests. Never reuse signature nonces in real systems.
