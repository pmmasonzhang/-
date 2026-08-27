# signcryption-benchmark-lab

A small **signcryption-style engineering lab** that composes X25519 ephemeral key agreement, HKDF-SHA256, AES-256-GCM, Ed25519 signature binding, and reproducible CSV timing.

## Important: this is not my thesis protocol

This repository **does not implement my SM2-SM9 certificateless heterogeneous signcryption thesis construction** and is not presented as a new cryptographic scheme. It is a deliberately small engineering exercise used to understand KEM-DEM composition, context binding, negative testing, and benchmark methodology with readily available primitives.

## AI-assisted development disclosure

This project was developed with **AI coding assistance (ChatGPT/Codex-style tools)**. I specified the cryptographic structure and binding requirements, reviewed the generated code, ran the test suite and benchmark, and interpreted the results. **My independent coding ability is currently foundational and is being strengthened**. I use AI as an implementation aid while keeping responsibility for the cryptographic reasoning, verification, and result interpretation.

## Test and benchmark

```bash
pip install -r requirements.txt
PYTHONPATH=. pytest -q
PYTHONPATH=. python -m signcryption_lab.benchmark --iterations 50 --output benchmark_results.csv
```

The benchmark reports mean, median, and p95 latency. Results are machine- and software-stack-specific and must not be compared directly with unrelated papers unless the execution environment and implementation assumptions are controlled.

## Security limitations

Educational use only. This is a composition demo, not a formally proven signcryption construction, not a production protocol, and not a GM/T / GB-compliant SM2-SM9 implementation.
