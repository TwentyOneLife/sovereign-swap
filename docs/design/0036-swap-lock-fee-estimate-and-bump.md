# 0036 Swap lock fee: estimate it, raise a stuck lock, warn before the timelock

Status: design, decided 2026-12-05. Builds on [0015](0015-safe-swap-lifecycle.md) (the swap lifecycle)
and [0017](0017-user-held-signing-psbt-handoff.md) (interactive funding). Steps 1, 3 and 4 are implemented,
and step 2 for a lock the hot funding wallet signs (a remote signer takes the same call, untested); the parked bump for cold and interactive funding is
not yet.

## Problem

A swap's lock (funding) transaction pays a **fixed** rate: `btc_funding_fee_rate` and
`xbtc_funding_fee_rate`, default 2 sat/vB (`0` lets the node estimate), passed to
`walletcreatefundedpsbt` with `replaceable: true` (`ChainNode::fund`). The fixed default is deliberate: fee
estimation can fail on a quiet BTC (Blake2b) chain. Nothing raises the fee of a lock that does not confirm.

Claims and refunds already do it right: `rate_spend` takes the node's conservative 3-block estimate (15
sat/vB when it cannot estimate), never below a floor, and only ever raises the fee of a later rebuild.

On 2026-12-04 the BTC (Blake2b) chain had a 40-minute block gap and a backlog of about 1,000 transactions,
and the blocks that came were filled from the top: block 984,747 took nothing under 1.39 sat/vB, with a
median of 4.80. A lock at 2 sat/vB would have waited several blocks. A late lock eats into the time the
counterparty has before the timelock, which is what keeps a swap safe.

## Proposal

1. **Estimate the lock rate.** `estimatesmartfee` for 3 blocks (conservative, like `rate_spend`), never
   below the configured rate (which becomes the floor, default still 2) nor the node's `mempoolminfee`,
   and never above a per-chain cap (default 100 sat/vB on BTC (SHA256), 50 on BTC (Blake2b)). On a chain
   that cannot estimate, the floor is used, which is today's behaviour. `0` keeps meaning "the node's own
   estimate, no floor".
2. **Raise a stuck lock.** A lock not in a block after 3 blocks of its chain, or whose rate has fallen
   under the current 2-block estimate, is replaced with a higher fee, the HTLC output unchanged (the
   counterparty finds the lock by its script, so a new txid is fine). Per funding mode:
   - **Hot**: the daemon bumps it itself (`bumpfee` on the funding wallet; the replacement takes the
     extra fee from our change). The swap record follows whichever version confirms.
   - **Cold / interactive with a wallet**: the daemon builds the replacement (`psbtbumpfee`) and parks it
     for signing, as it parks the first funding PSBT, and the swap detail shows "Speed up: sign this".
   - **Output-only**: the user's own wallet built the funding; the swap detail asks the user to bump it
     there (Sparrow offers RBF on an unconfirmed transaction; other wallets may only allow CPFP).
   Each step only ever raises the rate, and stays within the BIP125 rules.
3. **Warn before it gets dangerous.** When a lock is still unconfirmed after a quarter of the blocks its
   side of the swap has before the timelock, the daemon emits an event and the swap shows a warning; the
   operator's watcher (the activity watcher) pages on the same condition.
4. **Show the rate.** The swap detail shows each lock's rate in sat/vB and its fee in sats, next to the
   chain's current estimate.
5. **Claim and refund stay as they are.**

## Alternatives considered

- **Raise the fixed default** (say 5): overpays on most days and still strands a lock on a bad one.
- **Estimation with no floor** (today's `0`): fails on a quiet chain, which is why the default is fixed.
- **CPFP from the change instead of RBF**: needs a second transaction and works only where we hold the
  change key; RBF is already enabled on every lock.

## Risks

- **A replacement races the original**: either may confirm; the swap must accept both. The record keeps
  both txids until one is in a block, and the counterparty's view is by script, not txid.
- **Interactive users who do not sign the bump**: the warning in step 3 still fires; the timelock rules of
  0015 decide the rest exactly as for any slow lock.
- **The cap blocks a lock in a true fee spike**: the lock waits, and the warning fires; better than paying
  without limit on the user's behalf.

## Test plan

- Unit: the rate rule (estimate, floor, `mempoolminfee`, cap, no estimate), the bump trigger by blocks
  and by estimate, the warning threshold against each side's timelock.
- Regtest: a lock funded at a low rate while the node is given a higher minimum, not mined, bumped by the
  hot path; the swap completes with the replacement. The interactive path: the parked bump PSBT signed by
  the regtest wallet and accepted as a replacement.
- The edge-case table row 11 (a slowly confirming lock) gains a two-engine test with a bump.

## Decision

Owner, 2026-12-05: as proposed. Caps 100 sat/vB on BTC (SHA256) and 50 on BTC (Blake2b), a bump after 3
blocks, the warning at a quarter of the window.

## Implementation notes

- **Step 1.** `engine::lock_fee_rate_sat_vb`: the 3-block conservative estimate (through the chain's
  backend, so an Electrum endpoint estimates when one is configured), capped by `lock_fee_cap_sat_vb`,
  never below the configured rate nor the node's `mempoolminfee` (rounded up). The cap bounds the
  estimate only: a floor the operator set above it, or a node minimum above it, still applies, because
  the first is an explicit choice and a lock under the second does not relay. The caps are constants;
  making them settings would need the package's config to follow.
- **Step 4.** The record keeps the rate the lock was funded at (`lock_fee_rate_sat_vb`, absent in older
  records and when the wallet or the user's own wallet chose it). The swap detail returns the rate, the
  fee (the rate times the signed lock's vsize, within a few sats of what the wallet paid) and the chain's
  2-block estimate now; the web app shows them in "What this swap costs you".
- **Step 2, the bump** (`Engine::tend_own_lock`, `ChainNode::bump_lock`). Each tick, while our stored
  lock waits unconfirmed: the height it was first seen is kept; after 3 blocks from then (or from the
  last raise), or once the 2-block estimate passes its rate, it is replaced at a quarter more (at least
  1 sat/vB more, at least the estimate, never past the cap), at most once per block. The replacement
  is built with `psbtbumpfee` and accepted only if it is fee-only: exactly the same inputs (the help text
  says it may add inputs, and an added input would bypass the replay guard, `minconf` and a
  silent-payment fee's derivation), the same outputs and scripts, exactly one value lower, and that
  output the funding wallet's own change, checked again after signing. Outputs are matched by script,
  not position: `psbtbumpfee` may reorder them (found by CI), so the HTLC can move to another vout,
  which is harmless because the lock is found by its script. It is signed through the chain's
  signer (`sign`, not the silent-payment path: the inputs are unchanged, so the fee output and its proof
  stay valid; the proof binds the inputs, not the txid), stored before it is broadcast, and a failure
  is logged without failing the tick. Once a version confirms, the record follows it.
- **Not for cold and interactive funding yet.** Their signer parks instead of signing, so `bump_lock`
  returns nothing and the lock gets the warning. Parking the bump for the user goes back through the
  signed-lock submit path, which is left for a change reviewed with the owner. Output-only funding was
  never ours to bump.
- **Step 3, the warning.** `lock_slow` on the record, set while the lock waits a quarter of our side's
  lock blocks, returned in the swap detail and shown as a warning that says what to do: nothing for a
  hot wallet, raise the fee in the user's own wallet otherwise. The operator's watcher can read the same
  field; wiring it there is an infra change.
- **The view after a raise.** The node wallet keeps listing the replaced lock, unconfirmed, until the
  replacement confirms. The node's lock view now prefers a confirmed entry, then one in the mempool,
  then any other, so it follows the replacement. It never hides an entry, because a just-mined one can
  leave the mempool before the wallet counts its block. An Electrum backend reads the server's view
  and needs no such rule.
- **Fee-bearing locks.** Checked by reading the verify side and by a test: the counterparty finds a
  normal fee output by script and value, and the silent-payment proof is built from the lock's inputs
  and searches all outputs, so neither depends on the txid or on output order. No wire message carries
  the lock's txid. Regtest `a_raised_fee_bearing_lock_still_verifies` (a silent-payment fee on both
  legs) raises the maker's lock and the swap completes; 8 of 8 parallel runs passed.
