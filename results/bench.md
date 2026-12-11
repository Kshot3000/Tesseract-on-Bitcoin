# Crate timings

Raw output of `cargo run --release --example bench -- 50` (medians, one thread).
Machine: Intel(R) Xeon(R) Processor, 4 vCPUs, cloud VM; rustc 1.97.0. Measured 2026-12-11.
"Verify spend" is the whole `p2mr::verify_input`: control block, BIP 341 sighash and signature.

| Leaf | Signature (B) | Keygen (µs) | Sign (µs) | Verify spend (µs) |
|---|---|---|---|---|
| Schnorr (BIP 340) | 64 | 77.5 | 80.4 | 64.5 |
| SLH-DSA-SHAKE-128s | 7856 | 193734.0 | 1441291.6 | 1422.6 |
| SLH-DSA-SHA2-128s | 7856 | 32036.0 | 243552.7 | 243.3 |
| ML-DSA-44 | 2420 | 106.8 | 327.6 | 83.1 |
| WOTS+ n=16 | 560 | 61.5 | 158.5 | 31.0 |
| WOTS+ n=32 | 2144 | 160.8 | 415.6 | 79.5 |
