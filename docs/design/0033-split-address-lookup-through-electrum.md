# 0033 Split: look up an address's coins through the Electrum server

Status: design, proposed 2026-12-05. Builds on [0024](0024-coin-split-replay-protection.md) (the split
service) and [0016](0016-electrum-chain-backend.md) (the Electrum client). Not yet implemented.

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
3. **A whole wallet as a descriptor.** Accept an output descriptor, as Sparrow exports it
   (`wpkh([fingerprint/84h/0h/0h]xpub.../0/*)`, also `tr`, `pkh`, `sh(wpkh)`). The node derives the
   addresses itself (`getdescriptorinfo`, then `deriveaddresses` for receive and change), so the daemon
   carries no derivation code of its own. Standard gap limit: stop after 20 unused addresses in a row,
   checked with `blockchain.scripthash.get_history`.
4. **`scantxoutset` stays as the fallback** when no BTC (Blake2b) Electrum endpoint is set. It keeps the
   background job, and gains a cancel (`scantxoutset abort`) and the progress the node reports
   (`scantxoutset status`), so the hour is at least visible.
5. **The specific-coin field** (`txid:vout`) stays as it is; it is already fast (one lookup).

## Alternatives considered

- **An address index on the node** (`-addressindex` exists only in forks): not in Bitcoin Core or Knots,
  and a node patch is out of proportion.
- **A wallet import** (`importdescriptors` into a scratch watch-only wallet, then `rescanblockchain`):
  as slow as a scan, and it leaves user descriptors in the node's wallet directory.
- **Electrum on the SHA256 side**: the coin must be unspent on BTC (Blake2b) for the split, which is
  where its twin is moved, so the BTC (Blake2b) Electrum server is the one that answers the question.

## Risks

- **Privacy of the lookup.** The operator's Electrum server learns which addresses a user checked, the
  same as with `scantxoutset` on the operator's node today. A descriptor reveals far more: every address
  of the wallet, past and future. The Split tab must say so next to the descriptor field, and the daemon
  must not log or persist descriptors or address lists (they live only for the request).
- **Electrum trust.** Electrum returns what it indexed; a stale or lying server could hide or invent a
  coin. Every coin is re-checked on the node (`prepare_input`), so an invented coin is refused, and the
  user can always fall back to the specific-coin field for a coin Electrum missed.
- **Load.** A descriptor with a long history means many `get_history` calls. The gap limit, the address
  cap and one lookup at a time per request bound it.

## Test plan

- Unit: scripthash of each address type (the existing vector tests), descriptor parsing errors, the gap
  limit stopping rule against a canned Electrum responder (the pattern `electrum.rs` tests already use).
- Regtest: the existing split regtest pair with an Electrum server is not available in CI, so the lookup
  runs against the canned responder, and `prepare_input` against the real node; the fallback path keeps
  its current regtest.
- Live, once: Check an address and a Sparrow descriptor against the operator's Shulcrum; time it.

## Decision needed

Whether a descriptor (whole wallet) belongs in the hosted service at all, given what it reveals to the
operator, or only in a self-hosted client. The address list is useful either way.
