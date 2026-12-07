# Search report

Enumerated 4608 combinations; 2304 pass hard constraints; 2304 feasible under caps none.
Score = weighted residual risk + 0.15 x cost. Estimates are assumptions in design_space.json.

## Best by score
`cipher=aes256_gcm_chunked, key_custody=cloud_kms, runtime=none, api=no_external_access, provenance=none, leak_trace=none, governance=single_admin`
risk 0.4771, cost 1.750

| threat | residual |
|---|---|
| disk_theft | 0.109 |
| insider_storage | 0.118 |
| host_root | 1.000 |
| cloud_operator | 0.700 |
| api_extraction | 0.020 |
| supply_chain | 0.400 |
| coerced_custodian | 0.800 |
| leak_attribution | 1.000 |

## Pareto front (80 designs, cheapest to safest; 15 shown, all in results.json)
- risk 1.000 / cost 0.00: cipher=none, key_custody=key_next_to_file, runtime=none, api=open, provenance=none, leak_trace=none, governance=single_admin
- risk 0.698 / cost 0.75: cipher=aes256_gcm_chunked_keycommit, key_custody=passphrase_scrypt, runtime=none, api=open, provenance=none, leak_trace=none, governance=single_admin
- risk 0.607 / cost 1.25: cipher=aes256_gcm_chunked_keycommit, key_custody=cloud_kms, runtime=none, api=open, provenance=sha256_manifest, leak_trace=none, governance=single_admin
- risk 0.477 / cost 1.75: cipher=aes256_gcm_chunked, key_custody=cloud_kms, runtime=none, api=no_external_access, provenance=none, leak_trace=none, governance=single_admin
- risk 0.432 / cost 2.25: cipher=aes256_gcm_chunked, key_custody=cloud_kms, runtime=os_hardening, api=no_external_access, provenance=none, leak_trace=none, governance=single_admin
- risk 0.368 / cost 2.66: cipher=aes256_gcm_chunked_keycommit, key_custody=cloud_kms, runtime=none, api=no_external_access, provenance=none, leak_trace=none, governance=two_person_immutable_audit
- risk 0.300 / cost 3.10: cipher=aes256_gcm_chunked_keycommit, key_custody=cloud_kms, runtime=gpu_cc_tee, api=no_external_access, provenance=none, leak_trace=none, governance=single_admin
- risk 0.284 / cost 3.36: cipher=aes256_gcm_chunked, key_custody=hsm_shamir_2of3, runtime=none, api=no_external_access, provenance=sha256_manifest, leak_trace=none, governance=two_person_immutable_audit
- risk 0.232 / cost 3.71: cipher=aes256_gcm_chunked, key_custody=passphrase_scrypt, runtime=gpu_cc_tee, api=no_external_access, provenance=sha256_manifest, leak_trace=none, governance=two_person_immutable_audit
- risk 0.180 / cost 4.21: cipher=aes256_gcm_chunked_keycommit, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee, api=no_external_access, provenance=none, leak_trace=none, governance=two_person
- risk 0.131 / cost 4.71: cipher=aes256_gcm_chunked_keycommit, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee, api=no_external_access, provenance=sha256_manifest, leak_trace=none, governance=two_person_immutable_audit
- risk 0.110 / cost 5.21: cipher=aes256_gcm_chunked, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee, api=no_external_access, provenance=none, leak_trace=per_copy_watermark, governance=two_person_immutable_audit
- risk 0.095 / cost 5.61: cipher=aes256_gcm_chunked, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee, api=no_external_access, provenance=signed_manifest_transparency_log, leak_trace=per_copy_watermark, governance=two_person
- risk 0.070 / cost 6.36: cipher=aes256_gcm_chunked, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=signed_manifest_transparency_log, leak_trace=per_copy_watermark, governance=two_person_immutable_audit
- risk 0.069 / cost 6.46: cipher=aes256_gcm_chunked_keycommit, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=signed_manifest_transparency_log, leak_trace=per_copy_watermark, governance=two_person_immutable_audit

## Robustness (150 trials, each estimate shrunk by 0-30%)
- 60% of trials: `api=no_external_access, cipher=aes256_gcm_chunked, governance=single_admin, key_custody=cloud_kms, leak_trace=none, provenance=none, runtime=none`
- 40% of trials: `api=open, cipher=aes256_gcm_chunked, governance=single_admin, key_custody=cloud_kms, leak_trace=none, provenance=none, runtime=none`

## What this does not cover
Side channels beyond the listed threats, bugs in the TEE or in your code, model-level attacks (backdoors, training-data leakage), and anything absent from design_space.json.
