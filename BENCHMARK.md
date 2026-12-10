# AutoImmune Phase 1 Benchmark Results

| Target | CWE | Naive (1-Shot) | AutoImmune (Proof-Gated) | Attempts | Time-to-Heal |
| :--- | :--- | :---: | :---: | :---: | :---: |
| C Stack Buffer Overflow | CWE-121 | FAIL | VERIFIED | 1 | 4.0s |
| C Integer Wrap Heap Overflow | CWE-190 | FAIL | VERIFIED | 1 | 5.4s |
| Python OS Command Injection | CWE-78 | PASS | VERIFIED | 1 | 4.3s |
| Python Path Traversal | CWE-22 | FAIL | VERIFIED | 1 | 4.9s |

- **Naive Single-Shot Verified Rate:** 25% (1/4)
- **AutoImmune Proof-Gated Verified Rate:** 100% (4/4)
- **Median Time-to-Heal:** 4.6s
