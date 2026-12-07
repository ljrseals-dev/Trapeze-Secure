# Brute Genius plan: secure Trapeze deployment

Written fresh for this repo; the original `brute_genius_plan.md` was not supplied. The format is
simple on purpose so it can be ported to the Brute Genius MCP server: `design_space.json` is the axis list.

## Objective
Find the deployment design that minimises weighted residual risk to model weights across eight named
threats, at a stated cost, and show the trade-offs rather than one magic answer.

## Threat model (adversaries defined by capability, not identity)
Cryptography and access control cannot tell who someone is. They only tell who holds a key or an
attested machine. Keeping hostile state-level actors out means removing the capabilities they would
use: stolen storage, insiders, root on the host, cloud-operator memory access, query extraction, tampering,
compelled custodians, and untraceable leaks.

## Method
1. **Axes** (`design_space.json`): cipher, key custody, runtime protection, API exposure, provenance,
   leak tracing, governance. 4x4x4x4x3x2x3 = 4,608 combinations.
2. **Hard constraints** (`valid()` in `search.py`): no key beside the file, attested key release needs an
   external key service, split custody needs more than one human, and so on. 2,304 survive.
3. **Scoring**: per threat, residual = product of (1 - m) over every layer that helps. File-at-rest
   confidentiality is cipher strength x key-custody strength. Risk = weighted sum of residuals.
   Score = risk + lambda x cost.
4. **Output**: best design, Pareto front, per-threat residuals, `--max-residual` caps.
5. **Robustness**: 150 trials with every estimate shrunk by 0-30%; report how often each design still wins.

## Run
    python3 search.py                                   # balanced
    python3 search.py --lam 0.02 --max-residual disk_theft=0.05 ...   # security-first
    python3 search.py ... --exclude api=no_external_access            # model must serve users

## Results (security-first caps; see results_*/REPORT.md)
- Air-gapped: AES-256-GCM chunked, 2-of-3 HSM key split, attested confidential-GPU key release, signed
  manifest in a transparency log, per-copy watermark, two-person control with immutable audit log, no external API.
- Served: the same, with an authenticated, rate-limited, monitored API. API extraction is then the weakest
  point (residual about 0.25).

## What this does not prove
The mitigation numbers are estimates. Edit them. The ranking is only as good as they are. TEE and
implementation bugs, side channels, model backdoors, training-data leakage and legal compulsion of the
whole organisation are outside the model. Weights are plaintext in RAM/VRAM while running; only
confidential computing narrows that, and it narrows it, not eliminates it.

## Implemented here
`vault.py`: AES-256-GCM, 1 MiB chunks, HKDF per-file key, header+index+last-flag in AAD, key commitment,
Shamir k-of-n key split, atomic decrypt. `tests/test_vault.py` covers round trips, bit flips,
truncation, chunk swap, wrong key, share thresholds. Not yet built: TEE attestation, watermarking,
transparency-log signing, API monitoring. Those are the next modules.
