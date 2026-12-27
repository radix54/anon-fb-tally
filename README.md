[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# anon-fb-tally

Round opener and closer: at opens_at creates the round's k_eph under k_M (D11); at closes_at drops invalid items, counts distinct signers, publishes a crypto/rand shuffle if d >= t, destroys k_eph, and purges expired rounds.

Part of the anonymous feedback system (anon-fb). See the architecture and
crypto protocol spec for the design; decision numbers (D1-D27) refer to it.

## Rules

- No HTTP route at all.
- Shuffle with Fisher-Yates over crypto/rand only.
- Open in one transaction: insert the wrapped k_eph, set state = open.
- Close in one transaction: publish, delete staging rows, delete the wrapped k_eph.
- Owns the `submissions` schema. submission-service gets only INSERT on
  `staging` and SELECT on `round_keys`. The `viewer` role, which anyone may use,
  gets SELECT on `staging` and `published_feedback`, never on `round_keys`.

## How it works

Once a minute, as `tally_svc`:

1. **Open.** Each scheduled round with `opens_at` ≤ now gets a fresh 32-byte
   k_eph from crypto/rand, sealed under k_M with AAD `"apocm/keph/v1" ‖ rid`
   in `round_keys`, and state `open`, in one transaction (D11).
2. **Close.** Each open round with `closes_at` ≤ now is taken with
   `FOR UPDATE SKIP LOCKED` and marked `closing`. Its key row is locked
   `FOR UPDATE`, which waits for submissions in flight. Every staged record
   is opened under k_eph and checked: size, header and signature. This is the
   only place on the server that checks a signature (SR2): submission-service
   stores every well-formed item (NFR4). A record that fails is dropped, and
   the log says how many were. Records are read one at a time, so junk never
   fills the memory. Link tags stay in memory.
3. **Decide.** With fewer than t distinct tags the round is `discarded`, and
   neither the number of signers nor of records is kept (FR5). Otherwise
   every valid record is published in a Fisher-Yates order drawn from crypto/rand,
   written at positions 0, 1, … in that order (SR9). Either way the staged
   rows and the round key are deleted (crypto-shredding), `retention_until`
   becomes `closes_at` + `RETENTION_DAYS`, and everything commits at once.
   `VACUUM` then runs on `staging` and `round_keys`.

A k_eph that does not unwrap, or a damaged ring, is an error, never a
discard: the round stays open and the next run tries again, so a wrong k_M
cannot shred a round.

At start, after migrating `submissions`, the worker waits until
round-service has created `rounds.rounds`, checking once a second: the two
services start in no fixed order, and every step reads that table.

Once a day, starting when the worker starts, published items of rounds past
`retention_until` are deleted and the three tables are vacuumed (NFR2).
round-service empties the ring and pk_E of those rounds itself.

The shuffle's tests check, with chi-square tests over 60,000 shuffles, that
every item lands in every position and every order comes out equally often.
They also show that the tests catch a naive shuffle and a random rotation.

## Layout

| Path | Contents |
| --- | --- |
| `cmd/anon-fb-tally` | Reads the configuration and k_M, migrates `submissions`, waits for `rounds.rounds`, runs the loops |
| `internal/tally` | Opening, the close decision, the shuffle and the loop, over a small `Store` interface |
| `internal/store` | The PostgreSQL transactions behind `Store`, and the purge |
| `internal/config` | The environment variables below |
| `migrations` | The embedded `NNNN_name.up.sql` files: the `submissions` tables and grants |

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `DB_HOST` | `postgres` | Database host (port 5432) |
| `DB_NAME` | `apocm` | Database name |
| `DB_USER` | required | The `tally_svc` role |
| `DB_PASSWORD_FILE` | required | Docker secret file with that role's password |
| `K_M_FILE` | `/run/secrets/k_m` | k_M, 32 raw bytes, shared with submission-service only (D11) |
| `RETENTION_DAYS` | `90` | Days a closed round is kept after `closes_at` (D16); from 1 to 90 |
| `T` | `3` | The threshold t of every round (D23); at least 3; must equal round-service's |

Both may be made stricter than the spec's defaults, never weaker: the worker
refuses to start with `T` below 3 or `RETENTION_DAYS` above 90. Short
retention limits what a compromised enrollment-service (D1) or a future
quantum attacker can link.

## Development

```sh
make init       # once per clone: install Go tools, enable the commit-msg hook
make vet test   # vet and run the tests
make lint       # golangci-lint
make shellcheck # ShellCheck (native if installed, else Docker)
make fuzz       # run every fuzz target for FUZZTIME (default 30s)
```

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
