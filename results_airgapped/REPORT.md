# Search report

Enumerated 4608 combinations; 2304 pass hard constraints; 56 feasible under caps {'disk_theft': 0.05, 'insider_storage': 0.05, 'host_root': 0.25, 'coerced_custodian': 0.25, 'supply_chain': 0.2, 'api_extraction': 0.3}.
Score = weighted residual risk + 0.02 x cost. Estimates are assumptions in design_space.json.

## Best by score
`cipher=aes256_gcm_chunked, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=signed_manifest_transparency_log, leak_trace=per_copy_watermark, governance=two_person_immutable_audit`
risk 0.0698, cost 6.360

| threat | residual |
|---|---|
| disk_theft | 0.040 |
| insider_storage | 0.020 |
| host_root | 0.150 |
| cloud_operator | 0.060 |
| api_extraction | 0.020 |
| supply_chain | 0.034 |
| coerced_custodian | 0.110 |
| leak_attribution | 0.150 |

## Pareto front (13 designs, cheapest to safest; 13 shown, all in results.json)
- risk 0.131 / cost 4.71: cipher=aes256_gcm_chunked_keycommit, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee, api=no_external_access, provenance=sha256_manifest, leak_trace=none, governance=two_person_immutable_audit
- risk 0.121 / cost 4.96: cipher=aes256_gcm_chunked_keycommit, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=none, leak_trace=none, governance=two_person_immutable_audit
- risk 0.116 / cost 5.06: cipher=aes256_gcm_chunked, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=sha256_manifest, leak_trace=none, governance=two_person_immutable_audit
- risk 0.114 / cost 5.16: cipher=aes256_gcm_chunked_keycommit, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=sha256_manifest, leak_trace=none, governance=two_person_immutable_audit
- risk 0.096 / cost 5.51: cipher=aes256_gcm_chunked_keycommit, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee, api=no_external_access, provenance=sha256_manifest, leak_trace=per_copy_watermark, governance=two_person_immutable_audit
- risk 0.095 / cost 5.56: cipher=aes256_gcm_chunked, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=sha256_manifest, leak_trace=per_copy_watermark, governance=two_person
- risk 0.095 / cost 5.61: cipher=aes256_gcm_chunked, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee, api=no_external_access, provenance=signed_manifest_transparency_log, leak_trace=per_copy_watermark, governance=two_person
- risk 0.093 / cost 5.66: cipher=aes256_gcm_chunked_keycommit, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=sha256_manifest, leak_trace=per_copy_watermark, governance=two_person
- risk 0.086 / cost 5.76: cipher=aes256_gcm_chunked_keycommit, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=none, leak_trace=per_copy_watermark, governance=two_person_immutable_audit
- risk 0.081 / cost 5.86: cipher=aes256_gcm_chunked, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=sha256_manifest, leak_trace=per_copy_watermark, governance=two_person_immutable_audit
- risk 0.079 / cost 5.96: cipher=aes256_gcm_chunked_keycommit, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=sha256_manifest, leak_trace=per_copy_watermark, governance=two_person_immutable_audit
- risk 0.070 / cost 6.36: cipher=aes256_gcm_chunked, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=signed_manifest_transparency_log, leak_trace=per_copy_watermark, governance=two_person_immutable_audit
- risk 0.069 / cost 6.46: cipher=aes256_gcm_chunked_keycommit, key_custody=hsm_shamir_2of3, runtime=gpu_cc_tee_attested_release, api=no_external_access, provenance=signed_manifest_transparency_log, leak_trace=per_copy_watermark, governance=two_person_immutable_audit

## Robustness (150 trials, each estimate shrunk by 0-30%)
- 100% of trials: `api=no_external_access, cipher=aes256_gcm_chunked, governance=two_person_immutable_audit, key_custody=hsm_shamir_2of3, leak_trace=per_copy_watermark, provenance=signed_manifest_transparency_log, runtime=gpu_cc_tee_attested_release`

## What this does not cover
Side channels beyond the listed threats, bugs in the TEE or in your code, model-level attacks (backdoors, training-data leakage), and anything absent from design_space.json.
