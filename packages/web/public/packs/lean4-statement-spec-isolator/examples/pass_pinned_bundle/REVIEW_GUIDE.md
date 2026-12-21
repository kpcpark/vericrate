# Review Guide — Second-Price Auction Statement Isolation

> Human referees only need to audit `AuctionStatement.lean` and verify that its
> LF-normalized UTF-8 SHA-256 matches the immutable pin below.

## Pinned Statement Specification

| Statement File | Imports | LF-Normalized SHA-256 |
| --- | --- | --- |
| `AuctionStatement.lean` | `Mathlib.Data.Rat.Defs`, `Mathlib.Data.Fin.Basic` | `2e961aa8cf41d075df45b58c4efc41a275bab3573cd93efbbdcd9ba3eedb301c` |

## Referee Pre-Flight Command

```bash
python verify.py .
```

Expected outcome: `"ok": true`, `"errors": []`, zero `:= by` tactic proofs, zero
`sorry`/`admit`, and zero non-standard imports.
