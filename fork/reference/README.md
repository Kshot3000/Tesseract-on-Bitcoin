# The SHRINCS authors' code

`shrincs.py` is the reference implementation from BIP 363 (SHRINCS, draft 0.2.0), copied unchanged from
[SHRINCS/bips](https://github.com/SHRINCS/bips), commit `19e39029f73ff8a1b096ec67798d8d9675955406`,
file `bip-0363/impl/shrincs.py`. SHA-256 of the file:
`cd481acc116bab3ada824498389e76735ca4a8f0beccfa7ee0fb8ab22228778a`.

Authors: conduition, Ethan Heilman, Mikhail Kudinov, Oleksandr Kurbatov, Jonas Nick, remix7531.
Licence: CC0-1.0 or MIT, at your option. It is not covered by this repository's own licence.

It is here to make test signatures and to check the node's own verifier, which was written separately
from the BIP's text. Its authors say it is for demonstration only: slow, not constant-time, and with no
state management. Never use it with real keys.
