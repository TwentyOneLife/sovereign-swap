# 0035 Split: a consumed marker, and how a stuck split is sped up

Status: decided 2026-12-05 (B, the consumed marker). Changes [0024](0024-coin-split-replay-protection.md) (the lent-marker
move). The consumed marker is implemented; "Speed up" is not yet. Two requests from an end-user test conflict, so they are decided together.

## Problem

Today the marker is **lent**: it comes back in full as a third output, the marker change. That change is
then tainted and never lent again (every user's split would otherwise spend the previous one's change and
chain all users into one cluster), so each split costs one marker anyway, and the pool keeps a taint list
forever.

Two requests came out of the test on 2026-12-04:

- **A, keep the change and use it for CPFP.** The user's ALL signature fixes the split's fee; a stuck split
  could only be replaced (RBF) with the user signing again. The service owns the change output, so it could
  spend it in a child that pays for both, without the user.
- **B, consume the marker.** Use a small marker and let its whole value go to the network fee: no change
  output, no taint list, no link between users through our change, and a smaller transaction.

They conflict: B removes the very output A would spend.

## The numbers

A split with one P2WPKH user coin and a P2WPKH marker (vsize as `split_vsize` counts it): two inputs of
68.5 vB, a P2WPKH separated output (31 vB), the taproot fee output (43 vB) and today's P2WPKH marker change
(31 vB), plus 10.5 vB overhead: about 253 vB, or 222 vB without the change. At the 1 sat/vB the BTC
(Blake2b) chain mostly clears, the whole network fee is about 220 to 250 sats.

- **Today**: the user pays the network fee out of their own output; the marker returns.
- **B**: a marker of about 300 sats pays the whole fee at up to 1.35 sat/vB by itself. The user pays only the
  part of the fee above the marker's value, usually nothing. Our cost is the marker, about 300 sats per
  split, well under the smallest service fee (330 sats at the 65,801-sat minimum coin).
- **A's CPFP child**: one more transaction of about 110 vB, paid by us, only for a stuck split.

## Proposal: B, with a user-signed replacement for a stuck split

1. **Consumed marker.** `build_split_psbt` writes two outputs, the separated output and the service fee.
   The network fee is `max(0, needed - marker)` from the user's output, where `needed` is today's rate
   rule (sovereign-swap#339) times the two-output vsize. Markers are refilled at about 300 sats each (an
   input has no dust limit; a refill output to a P2WPKH address needs 294). `MIN_MARKER_SAT` drops to
   match.
2. **No taint list for new splits.** There is no change to taint. The existing list stays, so the change of
   splits made before this change can still never become a marker.
3. **A stuck split is replaced, not CPFP'd.** The split is already replaceable (`Sequence::ENABLE_RBF`).
   A "Speed up" action in the Split tab builds a replacement with the same inputs, the marker included, and
   a smaller separated output at a higher rate; the user signs it once more (the same device, the same
   coin), and the daemon co-signs the marker as at submit. Offered when the split is not in a block after
   3 blocks, or when the node's 2-block estimate rises above the split's rate. The user can also do CPFP
   from their own separated output in their BTC (Blake2b) wallet, without us.
4. **Byte-for-byte check unchanged.** Submit still requires the exact transaction built; a replacement is a
   new job built by the daemon, with its own expected transaction.

## Alternative considered: A, keep the change and CPFP from it

Rejected as the default, for three reasons:

- **It keeps the privacy cost** (a taint list for the life of the service, and our change output in every
  user's split), which B removes for good.
- **It works only in hot funding.** Under cold or descriptor-backed funding the change belongs to a
  watch-only wallet: the daemon cannot sign a child either, so a person would have to.
- **Its child spends split change**, so the child's output is tainted too, and the taint list grows with
  every bump.

What A does better: the user does nothing when a split is stuck. Given that the rate now follows the node's
estimate (#339) and stuck splits were rare in the test (one waited two blocks), a second signature in that
rare case is the smaller cost.

## Risks

- **Overpaying on a quiet chain**: a 300-sat marker in a 222 vB transaction pays 1.35 sat/vB where 1 would
  do. Bounded by the marker size; markers can be refilled smaller if the chain stays quiet.
- **Marker supply**: unchanged in count (one per split, as today), but each marker is spent for good. The
  refill procedure (runbook) makes 50 to 100 per transaction.
- **A replacement the user never signs**: the original stays valid and confirms eventually; nothing is lost.

## Test plan

- Unit: two-output layout, `max(0, needed - marker)` at rates below and above the marker's share, dust of
  the separated output, no taint entry on finish.
- Daemon regtest: a split with a consumed marker broadcast and rejected on SHA256 for missing inputs; a
  replacement built, user-signed, co-signed and accepted by the node as an RBF replacement.
- The existing taint test for change of earlier splits stays.

## Decision

Owner, 2026-12-05: B, the consumed marker. Refill size about 300 sats; "Speed up" is planned with it and may
follow in a later release if the consumed marker is ready first.

## Implementation notes

Two additions found while building it, and one interface change:

- **A largest marker.** A consumed marker goes whole to the fee, so a big coin of the funding wallet,
  if ever picked, would be burned. The pool takes only coins from `MIN_MARKER_SAT` (294) to
  `MAX_MARKER_SAT` (1,000); a larger coin stays in the wallet for refills. The 1,000-sat markers made
  before this change stay usable.
- **The fee address, not a taint.** With no taint entry, a service fee output paid to an address of the
  funding wallet could look like a marker (it is a child of a marker). The marker scan skips every coin
  paid to a configured BTC (Blake2b) fee address instead.
- **Build reports the marker's part.** Build returns `marker_fee_sat` beside `network_fee_sat` (the
  user's part), and the web app shows both.
