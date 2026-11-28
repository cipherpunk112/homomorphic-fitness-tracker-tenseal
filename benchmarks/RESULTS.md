# BFV benchmark results

Python 3.12.14, TenSEAL 0.3.16, x86_64. One thread per context. 5 measured sample weeks per successful configuration. See `environment.json` for the machine details.

Sample counts: 6720, 8000, 4500, 10000, 5200, 7010, 4870. Expected sum: 46,300. Maximum check: 7 × 100,000 = 700,000.

## Median latency (milliseconds)

| Degree | Mode | Result | Setup¹ | Encrypt/upload² | Encrypt/week | Cloud sum | Decrypt |
|---:|---|---|---:|---:|---:|---:|---:|
| 4096 | daily | PASS | 24.879 | 2.287 | 16.01 | 2.725 | 0.633 |
| 4096 | packed | PASS | 80.215 | 2.164 | 2.164 | 4.898 | 0.58 |
| 8192 | daily | PASS | 24.265 | 4.869 | 34.081 | 5.841 | 2.528 |
| 8192 | packed | PASS | 561.633 | 4.678 | 4.678 | 21.953 | 2.061 |
| 16384 | daily | PASS | 141.815 | 15.597 | 109.176 | 22.321 | 8.067 |
| 16384 | packed | PASS | 2,181.732 | 16.498 | 16.498 | 126.423 | 7.793 |

¹ Setup is the single measured context creation including any Galois keys. ² Encrypt/upload is the mean encryption-plus-serialization time per ciphertext within each sample week, then the median across runs. The cloud sum includes ciphertext loading and serialization. Decryption includes loading the result. Network, authentication, database and passphrase costs are excluded.

## Payload sizes (MiB; 1 MiB = 1,048,576 bytes)

| Degree | Mode | Public context | Each uploaded ciphertext | 1 day | 7 days | 30 days | Result/download | 7 days + key (Base64) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 4096 | daily | 0.128 | 0.084 | 0.084 | 0.591 | 2.533 | 0.084 | 0.959 |
| 4096 | packed | 5.917 | 0.084 | 0.084 | 0.084 | 0.422 | 0.084 | 8.001 |
| 8192 | daily | 0.517 | 0.412 | 0.412 | 2.887 | 12.372 | 0.412 | 4.538 |
| 8192 | packed | 50.167 | 0.412 | 0.412 | 0.412 | 2.062 | 0.412 | 67.439 |
| 16384 | daily | 1.962 | 1.742 | 1.742 | 12.191 | 52.249 | 1.742 | 18.871 |
| 16384 | packed | 410.200 | 1.742 | 1.742 | 1.742 | 8.708 | 1.742 | 549.255 |

Traffic columns show raw ciphertext upload bytes, with one separate context publication per key. Base64 adds roughly 33%; HTTP headers, JSON metadata and signatures are extra. The 30-day packed estimate uses four full week ciphertexts and a measured two-day vector. The packed mode sends the vector at once. The daily mode sends a scalar on each day. The live implementation also republishes the public context idempotently before each upload. For live traffic estimates include those transfers separately.

## Hosted daily-mode traffic

The live upload API sends the public context before each daily ciphertext. These estimates include Base64 expansion of both binary parts every day, but exclude JSON and headers. Each value is a total across two requests per day, not one request.

| Degree | Context request (bytes, Base64) | Ciphertext request (bytes, Base64) | 1 day | 7 days | 30 days |
|---:|---:|---:|---:|---:|---:|
| 4096 | 178,932 | 118,040 | 296,972 | 2,078,804 | 8,909,160 |
| 8192 | 722,716 | 576,596 | 1,299,312 | 9,095,184 | 38,979,360 |
| 16384 | 2,742,736 | 2,434,968 | 5,177,704 | 36,243,928 | 155,331,120 |

Raw plaintext baseline: one unsigned 32-bit integer per day, 4 bytes per upload, 28 bytes per seven-day week and 120 bytes per 30 days. Plaintext JSON and metadata will add overhead.

## Parameter checks

| Degree | Mode | Coefficient modulus bits | Security target | Outcome |
|---:|---|---:|---|---|
| 4096 | daily | 109 | SEAL default tc128 (classical) | Sample and maximum weeks decoded correctly |
| 4096 | packed | 109 | SEAL default tc128 (classical) | Sample and maximum weeks decoded correctly |
| 8192 | daily | 218 | SEAL default tc128 (classical) | Sample and maximum weeks decoded correctly |
| 8192 | packed | 218 | SEAL default tc128 (classical) | Sample and maximum weeks decoded correctly |
| 16384 | daily | 438 | SEAL default tc128 (classical) | Sample and maximum weeks decoded correctly |
| 16384 | packed | 438 | SEAL default tc128 (classical) | Sample and maximum weeks decoded correctly |

All contexts use TenSEAL's SEAL BFV defaults and the same plaintext modulus, 1,769,473. A 128-bit classical target is a parameter-selection standard, not an experimentally proven security level or a claim of quantum resistance. The application enforces degree 8192 and this modulus for hosted contexts.

## Interpretation

- The conservative weekly input bound keeps 700,000 below half the plaintext modulus, which is required for TenSEAL's signed decoding.
- Larger polynomial degrees trade memory and latency for the available noise budget. All comparisons use the standard default coefficient moduli, not an identical coefficient modulus.
- Packing can cut the number of uploads if the complete week is available together. Rotations require large Galois keys, a substantial extra context transfer and additional computation.
- Degree 4096 also passed the tested weeks and had smaller payloads and lower latency. Degree 8192 remains the chosen application parameter with more available computation headroom. The default coefficient modulus targets the same classical security level for each degree.
- The hosted path uses daily addition at degree 8192. Its per-request ciphertext and public context fit Vercel's 4.5 MB default body limit with Base64 overhead. Packed mode is a local experiment.
- 0 of the 6 configurations failed the tested cases. A passed sample confirms these operations; arbitrary multiplication depth requires separate validation. The Attack Lab also verifies rejection of an out-of-range daily count and unsupported hosted parameters.
- BFV additions protect the daily plaintext from the aggregation service. They do not prove honest aggregation. The trusted Client App handles keys, plaintext, and division; metadata remains visible to the Cloud Server.

References: [TenSEAL](https://github.com/OpenMined/TenSEAL), [SEAL BFV defaults](https://github.com/microsoft/SEAL/blob/main/native/src/seal/modulus.h), [Vercel Functions limits](https://vercel.com/docs/functions/limitations).
