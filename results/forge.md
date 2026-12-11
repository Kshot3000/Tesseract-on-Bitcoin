# Fee-bump forgery runs

Raw output of `cargo run --release --example forge -- 2 4 SEED` for seeds 1 to 10, one run each, a
20-minute limit per run. Two signatures from one WOTS+ n=16 key (a payment and one fee bump), then a
forged spend paying the attacker, checked by `p2mr::verify_input`. Machine: Intel(R) Xeon(R) Processor, 4 vCPUs, cloud VM. Measured 2026-12-11.

```
sigs=2 seed=1 threads=4 attempts=120905383 log2_attempts=26.8 seconds=7.2 rate_per_s=16811988 leafbook_refused_bump=true thief_amount=89865 lock_time=372486 forged_spend=ACCEPTED
sigs=2 seed=2 threads=4 attempts=258213 log2_attempts=18.0 seconds=0.0 rate_per_s=16684188 leafbook_refused_bump=true thief_amount=89998 lock_time=61604 forged_spend=ACCEPTED
```
