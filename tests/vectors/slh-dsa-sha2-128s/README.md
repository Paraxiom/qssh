# NIST ACVP vectors for SLH-DSA-SHA2-128s (a subset)

`tests/slh_dsa_nist_vectors.rs` runs these known-answer vectors. Each JSON file here is cut
from one file of the NIST ACVP-Server repository, taken at commit
[`975de31eb83d87039ec88934fdc47d8c312b892d`](https://github.com/usnistgov/ACVP-Server/commit/975de31eb83d87039ec88934fdc47d8c312b892d).
The files were downloaded without credentials from `raw.githubusercontent.com`.

| File here | Source in usnistgov/ACVP-Server | SHA-256 of the source file |
|---|---|---|
| `SLH-DSA-keyGen-FIPS205.json` | `gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json` | `d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920` |
| `SLH-DSA-sigGen-FIPS205.json` | `gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json` | `62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba` |
| `SLH-DSA-sigVer-FIPS205.json` | `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json` | `a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792` |

`extract.py` produced them from the downloaded files and checks those three checksums first:

```sh
python3 tests/vectors/slh-dsa-sha2-128s/extract.py <directory holding the three json-files directories>
```

## What was kept

Only qssh's parameter set, SLH-DSA-SHA2-128s, in the interface qssh uses: external, pure (no
pre-hash). The ACVP layout and field names are kept, and every value kept is copied unchanged.

| File | Kept | Cases |
|---|---|---|
| keyGen | every case | 10 |
| sigGen | every deterministic case (qssh signs deterministically) | 7, one with an empty context |
| sigVer | every case | 14: 2 to accept, 12 to refuse |

Dropped: the eleven other parameter sets, the `internal` interface, the pre-hash form, the
hedged signature cases (qssh does not sign that way), and the fields the tests do not read.

## What the tests check, and what they do not

- Key generation from NIST's three seeds gives NIST's secret and public keys.
- Signing NIST's messages with NIST's keys and contexts gives NIST's signatures, byte for
  byte. For the case with an empty context, the plain call qssh makes gives the same
  signature, and qssh's own verification accepts it and refuses it for another message.
- Verification accepts and refuses exactly what NIST's file says: signatures changed in each
  of their three parts, signatures one byte too short or too long, changed messages.

These are known answers for one parameter set. Passing them is not a validation or a
certification, and says nothing about timing or other side channels.
