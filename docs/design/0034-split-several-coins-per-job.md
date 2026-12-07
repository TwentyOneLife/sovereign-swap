# 0034 Split: several coins in one job

Status: decided 2026-12-05 (cap 20 coins), implemented. Builds on [0024](0024-coin-split-replay-protection.md) and
[0033](0033-split-address-lookup-through-electrum.md) (address lists).

## Problem

A split job today separates one coin to one destination. Protecting a wallet means one job per coin, and
each job uses up one marker (its change is never lent again), pays its own network fee, and takes its own
round of signing on the hardware wallet. A coin too small to clear the fee output's dust limit (under
65,801 sats with a taproot fee address) cannot be separated by the service on its own at all.

The API already takes a list (`sha_coins`), and `validate_split_inputs` sums the SHA-Coins, but
`build_split_psbt` writes everything to one destination.

## Proposal

**One job, several coins, one marker.** The inputs are the user's coins plus one lent marker; the outputs
are one separated output per destination, one service fee output (0.5% of the total, so small coins ride
along with large ones), and the marker change (or none, see design 0035).

**Pairing rule (owner, 2026-12-04).** Both Split fields take a comma or newline separated list:

| sources | destinations | result |
|---|---|---|
| 1 | 1 | as today |
| N | N | paired in order: the coins of source *i* go to destination *i* |
| N | 1 | everything to the one destination |
| any other count | | a red warning naming both counts; Build stays off |

A source is an address (all its pre-fork coins, from 0033) or a specific coin (`txid:vout`).

**Amounts.** Each destination receives its sources' value minus its share of the service fee and of the
network fee, both shared in proportion to value. Rounding goes to the largest output, so the outputs and
fees add up exactly.

**Checks, per entry.** Every source and every destination is validated on its own, with its own frame and
reason in the Split tab (as in sovereign-swap#342). Every destination output gets the dust check; a job
whose smallest destination would be dust is refused at Check, naming that destination. A cap of 20 coins
per job keeps the transaction, the signing on a hardware wallet and a stuck-fee bump manageable.

**Linking notice.** Before Build the tab says plainly: one job links all its coins together on BTC
(Blake2b), as common inputs of one transaction, whatever the destinations. The BTC (SHA256) side is not
affected. A user who wants coins kept apart runs separate jobs.

**Unchanged.** One marker per job; the submit gate (byte-for-byte match, ALL-family signature on every
user input) already handles any number of inputs; a job is still all user-held or all hot-wallet coins,
never a mix; the history entry already stores a list of inputs.

## Alternatives considered

- **One job per coin, built in a batch**: keeps coins unlinked, but costs a marker and a signing round per
  coin, which is the problem.
- **Pairing by amount or by address type**: hidden rules a user cannot predict; order is visible in both
  fields.
- **Free destination amounts**: the user types amounts per destination. More input, more ways to get it
  wrong, and the service fee and dust rules would have to be explained per line.

## Risks

- **Linking** is the real cost and is the user's choice; the notice above must be impossible to miss.
- **Signing load**: 20 inputs is a long confirmation on a Ledger; the cap can be lowered after a test.
- **Fee share disputes**: proportional sharing is shown per destination before Build, so nothing is
  hidden.

## Test plan

- Unit: the pairing table (1:1, N:N, N:1, mismatches), proportional shares that add up exactly, dust per
  destination, the 20-coin cap.
- Daemon regtest: a three-coin N:1 job and a two-coin N:N job built, signed by the regtest wallet, co-signed
  and broadcast; rejected on SHA256 for missing inputs, as today.
- Browser: the pairing warning and per-entry frames, driven against a mock as in sovereign-swap#342.

## Decision

Owner, 2026-12-05: a cap of 20 coins per job. Fees shared in proportion to value, as proposed.

## Implementation notes

- **API.** `/split/build` takes `groups`, a list of `{coins, dest}`, one separated output per group in
  that order, then the service fee output. The single form (`sha_coins` + `dest`) stays as one group.
  The pairing rule lives in the web app, which turns its two fields into groups; the daemon checks what
  it is sent: at most 20 coins, no coin twice, no group without coins, a dust check per destination
  before a marker is reserved (naming the destination). Build returns `outputs`, each destination's
  value and fee shares.
- **On top of the consumed marker (0035).** The outputs are the destinations and the service fee, no
  marker change. The user's part of the network fee is what the marker does not cover, shared in
  proportion like the service fee.
- **Sources.** Addresses first, then specific coins, in the order listed. A source with no coin to
  protect is not skipped: it is named and Build stays off, so the pairing the user sees is the pairing
  that is built.
- **A hot job** (coins in the swap's own funding wallet) gets a fresh funding-wallet address per group.
- **History.** A job's entry lists its destinations, comma separated.
- **Address lookup** still uses the node's `scantxoutset`, one address at a time; 0033 makes it fast.
