# Trapeze Vault 

"""trapeze-vault: authenticated, chunked AES-256-GCM encryption for model weight files.

Design (see brute_genius_plan.md for why):
  * Per-file key = HKDF-SHA256(master, random 32-byte salt). A random salt per file means the
    deterministic chunk nonces below are never reused under one key.
  * Chunks (default 1 MiB) are each AES-256-GCM. AAD binds SHA-256(header) + chunk index + last-flag,
    so reordering, dropping, duplicating or truncating chunks, or editing the header, fails.
  * A key-commitment value in the header makes a wrong key fail loudly and closes the
    multi-key weakness of plain GCM.
  * Master key comes from: Shamir k-of-n shares (GF(256)), a hex keyfile, or a passphrase (scrypt).
  * Decrypt writes to a temp file and renames only after every chunk verifies.
Limits: protects files at rest and in transit. It cannot protect weights once decrypted in RAM/VRAM;
that needs confidential computing. Python does not guarantee key zeroization.

A brute-force search also can't prove a model is "the most secure ever built." It can rank candidate designs against a threat model, but the model has to be written down first.

On keeping bad actors out of the weights, encryption and access control work by who holds the keys. They can't filter people by who they are. Locking out hostile state-level adversaries is a real and solvable goal. The design I'd score candidates against:

- **Weights at rest:** AES-256-GCM in chunks, with each chunk bound to its file and position so pieces can't be swapped. Keys come from a hardware-backed key hierarchy (HSM or KMS), with a signed manifest and a hash chain for tamper evidence.
- **Weights in use:** encryption can't protect weights while the model runs, so use confidential computing (TEEs with remote attestation) so keys are released only to verified machines.
- **Access and leaks:** split-key release (multiple custodians must approve), rate-limited and logged API access to resist weight extraction, and per-copy watermarking to trace leaks.

Send me `brute_genius_plan.md` and say what you mean by "organic weights." Then I'll build an encrypted-checkpoint tool for Trapeze's safetensors files and score the options against that plan. If you'd rather not wait, I can write the AES-256-GCM vault now and run it on `trapeze-nano`.
