# 0033 Split: look up an address's coins through the Electrum server

Status: design, decided 2026-12-05 (no wallet descriptor; see Decision). Builds on [0024](0024-coin-split-replay-protection.md) (the split
service) and [0016](0016-electrum-chain-backend.md) (the Electrum client). Implemented (see
Implementation notes).

## Problem

The Split tab's main path is "enter your BTC (SHA256) address, we find its coins". Today that is
`POST /split/scan`, which runs `scantxoutset` on the BTC (Blake2b) node in a background job (#206) and
classifies each coin it finds. `scantxoutset` walks the whole UTXO set: on a mainnet node it took **about
an hour** per address in an end-user test (2026-12-04), and the node runs one scan at a time, so a second
user's Check waits behind the first. bitcoind indexes coins by outpoint, not by address; a synced node does
not help.

The Electrum server for BTC (Blake2b), Shulcrum, already keeps a scripthash index. That is why a wallet
such as Shrike shows a balance in seconds. The daemon already has an Electrum client (`src/electrum.rs`,
design 0016) and a per-chain endpoint setting (`xbtc_electrum`).

## Proposal

1. **One lookup per address through Electrum.** For each address, `blockchain.scripthash.listunspent`
   with `scripthash(address.script_pubkey())` (the helper already in `electrum.rs`). Each returned coin
   (`tx_hash`, `tx_pos`, `value`, `height`; height 0 is in the mempool) then goes through the same checks
   as a coin typed by hand: `prepare_input` (the output exists and is unspent on the BTC (Blake2b) node)
   and the classifier. Electrum answers in well under a second per address, so the lookup becomes a
   normal request: no scan job, no polling.
2. **Several addresses per Check.** A comma or newline separated list, looked up one after the other (the
   pairing with destinations is design 0034). A cap of 20 addresses per Check.
3. **`scantxoutset` stays as the fallback** when no BTC (Blake2b) Electrum endpoint is set. It keeps the
   background job, and gains a cancel (`scantxoutset abort`) and the progress the node reports
   (`scantxoutset status`), so the hour is at least visible.
4. **The specific-coin field** (`txid:vout`) stays as it is and remains the main path: it is already fast
   (one lookup), and it is what the end-user test used.

## Alternatives considered

- **An address index on the node** (`-addressindex` exists only in forks): not in Bitcoin Core or Knots,
  and a node patch is out of proportion.
- **A wallet import** (`importdescriptors` into a scratch watch-only wallet, then `rescanblockchain`):
  as slow as a scan, and it leaves user descriptors in the node's wallet directory.
- **A whole wallet as an output descriptor (xpub)**, the node deriving addresses up to a gap limit: one
  entry for a whole wallet, but it shows the operator every address of that wallet, past and future, and
  the specific-coin field already covers the need. Rejected.
- **Electrum on the SHA256 side**: the coin must be unspent on BTC (Blake2b) for the split, which is
  where its twin is moved, so the BTC (Blake2b) Electrum server is the one that answers the question.

## Risks

- **Privacy of the lookup.** The operator's Electrum server learns which addresses a user checked, the
  same as with `scantxoutset` on the operator's node today. The daemon must not log or persist address
  lists (they live only for the request).
- **Electrum trust.** Electrum returns what it indexed; a stale or lying server could hide or invent a
  coin. Every coin is re-checked on the node (`prepare_input`), so an invented coin is refused, and the
  user can always fall back to the specific-coin field for a coin Electrum missed.
- **Load.** The address cap and one lookup at a time per request bound it.

## Test plan

- Unit: scripthash of each address type (the existing vector tests), list parsing and the cap, coins
  returned by a canned Electrum responder (the pattern `electrum.rs` tests already use).
- Regtest: the existing split regtest pair with an Electrum server is not available in CI, so the lookup
  runs against the canned responder, and `prepare_input` against the real node; the fallback path keeps
  its current regtest.
- Live, once: Check an address against the operator's Shulcrum; time it.

## Decision

Owner, 2026-12-05: no wallet descriptor. Address lists through Electrum, with the specific-coin field as the
main path.

## Implementation notes

- **The lookup** (`scan_address_electrum` in the daemon). With an Electrum endpoint set (see the last note), `POST /split/scan`
  answers `200 {status:"done", coins, via:"electrum"}` at once; without it, `202` and a scan job as
  before, so a caller that polls keeps working. One address per request; the web app sends them one
  after the other and refuses more than 20 per Find. If the Electrum server cannot be reached the
  request fails with that reason rather than starting the hour-long scan unasked; the specific-coin
  field still works.
- **Re-check on the node.** Each coin the server lists is accepted only if `gettxout` (mempool
  included) finds it unspent on the node **and** its script is exactly the address's script. Its value
  is the node's, not the server's. A coin the server invents, or one at another address, is dropped;
  the regtest has the server list both. `prepare_input` and the classifier run again at Build, as for a
  coin typed by hand.
- **Inline, with a coin cap.** The daemon serves each connection on its own thread, so a lookup never
  blocks other requests. Each coin still costs a node lookup and a classification inside the request,
  so an address holding more than 100 coins is refused (422) with a reason, and its coins can be
  entered as `txid:vout`. This keeps the request inside a proxy's timeout (Tor, the StartOS
  interface).
- **Fallback.** `GET /split/scan/{id}` returns `progress`, the percent from `scantxoutset status`;
  `DELETE /split/scan/{id}` runs `scantxoutset abort` and ends the job as `cancelled`. The node runs one
  scan at a time, so abort stops the one running.
- **Tests.** Unit: the `listunspent` reply parsing. Regtest: the forked pair with a canned Electrum
  server listing a pre-fork coin, a post-fork coinbase, an invented coin and a coin at another address:
  the first two come back classified, the other two are dropped. Stock Fulcrum cannot index the forked
  regtest chain (its BLAKE2b headers fail Fulcrum's hash check after the fork), which is why the test
  uses a canned server; the live check against Shulcrum remains the one in the test plan. Web app: a
  headless browser run against a mock checked the instant answer, the 20-address cap, and the
  fallback's progress and Cancel.
- **Not done here:** the live timing against the operator's Shulcrum. It needs a package release.
- **Turning it on: a split-only setting.** The lookup uses `split_electrum`, a BTC (Blake2b) Electrum
  endpoint read only by the split service, so an operator can make Find fast and keep the swap engine
  reading from the node. Empty falls back to `xbtc_electrum`, which also moves the swap engine's BTC
  (Blake2b) reads and broadcasts to that server (design 0016), then to the node scan. Owner decision,
  2026-12-07. The daemon regtest sets only `split_electrum`. A StartOS Shulcrum speaks only TLS, so the
  setting takes `ssl://host:port`; the certificate is checked against the BTC (Blake2b) node's Root CA
  on the LAN, or the onion vouches for it over Tor (design 0016, Transport). The daemon regtest runs
  the lookup over TLS with a minted CA.
