[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# anon-fb-tally

Round opener and closer: at opens_at fixes the round's ring and creates its k_eph; at closes_at drops invalid items, counts distinct signers, publishes a crypto/rand shuffle if there are at least t, and destroys k_eph. It also deletes the items of expired rounds.

Part of the anonymous feedback system (anon-fb).

## Rules

- No HTTP route at all.
- Shuffle with Fisher-Yates over crypto/rand only.
- Open in one transaction: read the enrolled keys, store the ring and the wrapped
  k_eph, set state = open.
- Close in one transaction: publish, delete staging rows, delete the wrapped k_eph.
- Owns the `submissions` schema. submission-service gets only INSERT on
  `staging` and SELECT on `round_keys`. The `viewer` role, which anyone may use,
  gets SELECT on `staging` and `published_feedback`, never on `round_keys`.

## How it works

Once a minute, as `tally_svc`:

1. **Open.** Each scheduled round with `opens_at` ≤ now gets its ring, every
   public key enrolled at that moment, sorted. It also gets a fresh 32-byte
   k_eph from crypto/rand, sealed under k_M with AAD `"apocm/keph/v1" ‖ rid` in
   `round_keys`, and state `open`. All of it is one transaction, and a database
   lock shared with enrollment-service keeps anyone from enrolling or leaving
   meanwhile (A1). If the number enrolled is now outside the round's `r_min` and
   `r_max`, the round is `discarded` instead.
2. **Close.** Each open round with `closes_at` ≤ now is taken with
   `FOR UPDATE SKIP LOCKED`. Its key row is locked
   `FOR UPDATE`, which waits for submissions in flight. Every staged record
   is opened under k_eph and checked: size, header and signature. This is the
   only place on the server that checks a signature (SR2): submission-service
   stores every well-formed item (NFR4). A record that fails is dropped, and
   the log says how many were. Records are read one at a time, so junk never
   fills the memory. Link tags stay in memory.
3. **Decide.** t is the one stored with the round. With fewer than t distinct
   tags the round is `discarded`, and
   neither the number of signers nor of records is kept (FR5). Otherwise
   every valid record is published in a Fisher-Yates order drawn from crypto/rand,
   written at positions 0, 1, … in that order (SR9). Either way the staged
   rows and the round key are deleted (crypto-shredding), `retention_until`
   becomes `closes_at` + `RETENTION_DAYS`, and everything commits at once.
   `VACUUM` then runs on `staging` and `round_keys`.

A k_eph that does not unwrap, or a damaged ring, is an error, never a
discard: the round stays open and the next run tries again, so a wrong k_M
cannot shred a round.

At start, after migrating `submissions`, the worker waits until round-service and
enrollment-service have created the tables it uses, checking once a second: the
services start in no fixed order.

Once an hour, and when the worker starts, published items of rounds past
`retention_until` are deleted and the three tables are vacuumed (NFR2).
round-service then deletes the rounds themselves.

The shuffle's tests check, with chi-square tests over 60,000 shuffles, that
every item lands in every position and every order comes out equally often.
They also show that the tests catch a naive shuffle and a random rotation.

## Layout

| Path | Contents |
| --- | --- |
| `cmd/anon-fb-tally` | Reads the configuration and k_M, migrates `submissions`, waits for the other schemas, runs the loops |
| `internal/tally` | Opening, the close decision and the shuffle, over a small `Store` interface |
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
| `K_M_FILE` | `/run/secrets/k_m` | k_M, 32 raw bytes, shared with submission-service only |
| `RETENTION_DAYS` | `90` | Days a closed round is kept after `closes_at`; from 1 to 90 |

The worker refuses to start with `RETENTION_DAYS` above 90. Short retention
limits what a compromised enrollment-service or a future quantum attacker can
link.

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
