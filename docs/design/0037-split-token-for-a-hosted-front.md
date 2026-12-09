# 0037 Split: a scoped token and public limits for a hosted front

Status: accepted 2026-12-07; changes 1 (scoped token, `/split/status`, scope isolation), 2 (public reservation window and cap), 3 (Electrum-only lookup under the split token) and 4 (proof of work) built. Decisions 7 and 8 (coins a public caller may name, public error answers) added 2026-12-09, change 5. Builds on [0024](0024-coin-split-replay-protection.md) (the split),
[0033](0033-split-address-lookup-through-electrum.md) (the Electrum lookup) and
[0035](0035-split-consumed-marker-or-cpfp.md) (the consumed marker). Off by default: a daemon that does
not opt in behaves exactly as today.

## Problem

An operator who offers the coin split to the public puts a web front in front of the daemon. Today the
daemon has one API token, and it opens everything: offers, swaps, the funding wallet, the event stream.
A front that holds that token is one bug away from the operator's wallet, so an allowlist in the front
is not enough on its own. The daemon itself has to know which caller is public and refuse the rest.

A public split also changes the cost of abuse. Today a Build reserves one marker for an hour, which is
fine for a few known users. Public requests cost nothing, so about as many anonymous Builds as there are
markers empty the pool, and every honest user then sees "no marker". The address lookup can do the same
to the node: without an Electrum server it falls back to `scantxoutset`, which walks the whole UTXO set,
one at a time, for up to an hour.

Limits by IP address do not work here. Over an onion every visitor arrives from the local Tor daemon, so
an IP limit sees one client, and a global per-minute limit lets one abuser lock everyone out. The limits
below are per job, per pool and by work.

## Decision 1: a second token, accepted only on the split surface

- **Opt-in by setting.** `SWAP_SPLIT_TOKEN_FILE` names a file. When set, the daemon loads the split token
  from it, or creates one (32 random bytes, hex, mode 0600) if the file does not exist. When unset, there
  is no split token and nothing below applies. The daemon refuses to start if the split token equals the
  operator token.
- **Who is calling.** Authorization returns a scope: `Operator`, `Split` or none. Both tokens are compared
  in constant time on every request, so the scope cannot be learned from timing.
- **The split surface,** re-derived from the Split tab's calls in `src/gui/app.js` when this is built:
  `POST /split/classify`, `/split/scan`, `/split/check-address`, `/split/build`, `/split/submit`,
  `/split/cancel`, `/split/verify`; `GET` and `DELETE /split/scan/{id}`; the stateless PSBT helpers
  `POST /psbt/ur` and `/psbt/from-ur`; and `GET /split/status` (Decision 2).
- **Everything else is 403 for the split token.** That includes the routes handled before the API
  router: the event stream (`/events`) and the page and its assets. It also includes `/status` (it
  reports the operator's offers, funding and both chains) and `POST /split/markers` (it rescans the
  funding wallet into the pool).
- **The operator token is unchanged.** It reaches everything it reaches today, including every route
  above.

## Decision 2: `GET /split/status`

The Split tab's chain card reads `/status`, which the split token may not see. A small read-only route
gives it what it needs and nothing more: both chain tips (height, and whether the node answers), the
number of markers a public Build could reserve now, whether the address lookup is available, and the
current proof-of-work difficulty (Decision 6). Both scopes may call it.

## Decision 3: jobs and scans carry the scope that made them

- Every split job and every coin scan records the scope that created it. A split-scope request for a job
  or scan made by the operator gets exactly the answer an unknown id gets, as if it did not exist: `GET`
  and `DELETE /split/scan/{id}` and `/split/cancel` answer 404, `/split/submit` its existing 410. The
  check runs before anything else in the handler (before Submit's in-progress mark, before any node
  call). The operator may act on both.
- Job ids made under the split scope are 128 bits and fail closed: if the random source cannot be read,
  the Build fails rather than issue a predictable id. (Today's 64-bit id ignores a read error, which
  would give every job the same id.)
- `scantxoutset status` and `abort` are node-wide, so a split-scope request never makes them (see
  Decision 5).

## Decision 4: a short reservation and a cap for public Builds

- **Short reservation.** A Build under the split token reserves its marker for 15 minutes
  (`SPLIT_PUBLIC_RESERVATION_SECS`), not the hour an operator Build gets. A failed Submit inside the
  window keeps the reservation, so a user who pastes the wrong PSBT can try again. Cancel releases it at
  once. No reservation, public or operator, expires while its Submit is running: its marker may be on
  its way to the network.
- **A cap.** Public reservations may hold at most half of the lendable pool (available plus reserved,
  rounded down, at least one). Above the cap a public Build gets 503 with a "busy, try again in a few
  minutes" message, and the operator can still build. An empty pool gives a public Build the same
  message, so a stranger is not told about the operator's funding wallet. `GET /split/status` reports
  what a public Build could reserve now: available markers within the cap.
- **State stays compatible.** The pool is persisted. The reservation map keeps its type; the public
  jobs are a new field with a serde default, and the expiry path takes both timeouts. Every place that
  expires reservations gets the public timeout. A test loads a state file written before this change.

## Decision 5: the lookup under the split token is Electrum only

With the split token the address lookup uses only the Electrum server (`split_electrum`, else
`xbtc_electrum`, design 0033). If none is set, the lookup answers 503 "lookup unavailable, enter your
coins as txid:vout" and never falls back to `scantxoutset`. A split-scope scan therefore never creates an
async node scan, and `GET`/`DELETE /split/scan/{id}` have nothing of the split scope's to act on.

Each lookup still costs the node a few calls per coin (classify reads each coin's transaction), bounded by
the coin cap, so it sits under the same proof of work as Build.

## Decision 6: proof of work on the public calls that cost work

- **Which calls.** Under the split token: `/split/scan`, `/split/classify` and `/split/build`. The operator
  token is exempt, and so are the cheap calls (status, submit, cancel, verify, the PSBT helpers).
- **The stamp.** A header `X-Split-Pow: <unix seconds>:<nonce>`. It is valid when SHA-256 over
  `sovereign-swap split pow v1`, the method and path, the timestamp, the nonce and the SHA-256 of the body
  has at least `D` leading zero bits; the timestamp is within two minutes of the daemon's clock; and the
  stamp has not been seen in the last four minutes. Binding the body means a stamp cannot be reused for
  another request.
- **Difficulty.** A base `D` that costs a browser about a second, raised by one bit for each further tenth
  of the public cap in use, so a flood gets slower for the flooder as the pool drains. `GET /split/status`
  reports the current `D`, and a stale stamp gets 428 with the current `D` so the front can retry.
- **Numbers.** The base difficulty and the step are set in the proof-of-work change, measured in a
  browser, not guessed here.

**Amended when built (change 4).** The exact stamp, so the daemon and the front agree byte for byte:

- **Header.** `X-Split-Pow: <t>:<nonce>`. `<t>` is unix seconds in decimal, without leading zeros;
  `<nonce>` is 1 to 32 characters from `0-9a-z`.
- **Preimage.** The bytes `sovereign-swap split pow v1`, `0x00`, the method, `0x00`, the path as the
  daemon receives it, `0x00`, `<t>`, `0x00`, the 32 raw bytes of SHA-256 over the body exactly as
  received, `0x00`, `<nonce>`. The nonce is last, so a client re-hashes only the end. The digest is
  SHA-256 over the preimage; its leading zero bits are counted from the first byte's top bit. A fixed
  test vector in the daemon's tests pins this; the front's tests check the same vector.
- **The front forwards the split surface at the daemon's own paths and the body byte for byte**, and
  filters on method and path only. Anything that rewrites the path or re-serializes the body breaks
  every stamp.
- **Order.** The stamp is checked right after the scope gate, before the body is parsed and before any
  node or Electrum call: an unstamped request costs the daemon one hash.
- **Refusals.** A missing, malformed, short, stale (outside two minutes of the daemon's clock),
  replayed (the same digest within four minutes) or other-request stamp gets **428** with
  `{"error", "pow_bits", "now"}`: the current difficulty and the daemon's clock, so a client with a wrong
  clock stamps with `now` and retries once. Freshness is still judged on the daemon's clock. The replay
  memory is bounded (100,000 digests, pruned by age); when full, a stamped request gets the busy 503.
- **`GET /split/status`** also reports `pow_bits` and `now`.
- **Measured** (2026-12-08, one Web Worker, an i7-7700K desktop): Chromium 156 145,000 SHA-256/s in
  plain JavaScript and 116,000/s with WebCrypto batched 256 at a time; Firefox ESR 153 159,000/s and
  160,000/s; Firefox ESR with the JIT off, as Tor Browser at Safer, **15,000/s** in plain JavaScript and
  **149,000/s** with batched WebCrypto. So the front hashes with batched WebCrypto, which holds about
  150,000/s with or without the JIT; a phone is assumed a few times slower.
- **Difficulty.** Base `D = 16` bits: 65,536 hashes expected, about half a second on that desktop and a
  few seconds on a slow phone. The step is one bit per **quarter** of the public cap in use, not per
  tenth: at most `D = 20` (16 times the work) when the cap is full, where a Build gets the busy answer
  anyway and scan and classify stay usable. One bit per tenth would reach 26 bits, about 7 minutes on the
  desktop, which would lock out an honest visitor while doing little to the flooder the cap already
  stops.

## Decision 7: a public caller names only its own pre-fork coins

Found while building the hosted front: Build checks that a named coin exists and is unspent, but not
whose it is or what it is. Under the split token that lets a stranger:

- **Spend the operator's money.** Any coin the hot funding wallet holds becomes a daemon-signed input
  (#314). A stranger names one, takes a marker, and submits the unsigned PSBT. The daemon signs it and
  broadcasts it. The value returns to the funding wallet, but the operator pays the network fee and loses
  a marker each time, for about a second of proof of work.
- **Jam other users.** A pool marker is itself a funding-wallet coin. Naming the marker reserved for
  someone else's job and broadcasting first makes that user's Submit fail.
- **Learn what the operator holds.** The Build answer (`daemon_signed`, no destination needed) says which
  outpoints are the operator's.

So Build refuses, before any marker is reserved:

- **in any scope**, a coin the marker pool holds, available or reserved. The operator has no reason to
  split a marker either.
- **under the split token**, a coin the funding wallet lists (hot or watch-only), and a coin that is not
  a SHA-Coin (post-fork coins need no split).

Ownership is asked two ways: every coin the wallet lists (`listunspent` from zero confirmations), and,
once the coin is fetched, whether the wallet owns or watches its script (`getaddressinfo`), which also
catches a locked coin.

Every one of these gets the same answer, `input <txid>:<vout>: this coin cannot be split by this
service`, so the answer does not say which rule refused it. Under the operator token the funding-wallet
path of #314 is unchanged.

This narrows the ownership oracle; it does not close it. Classify is public, so a caller knows whether
a coin is pre-fork. Two tells remain:

- For a pre-fork coin, "cannot be split" still means the operator holds it.
- The marker refusal answers before any node call, so its timing may differ.

Neither lets a caller move anything. Markers are post-fork, so they look like any other post-fork
coin.

Submit adds a second barrier: a public job with daemon-owned inputs is refused and never co-signed.
Build should already prevent such a job, so this only matters if that check is ever broken.

## Decision 8: public callers get public error texts

Several split answers carry an internal error verbatim: the node RPC transport error, `resolve funding
wallet`, `co-sign`, `finalize`, `broadcast failed: <raw>`, and the Electrum lookup errors, which print
the configured server (a LAN host in a typical setup). Under the split token:

- One filter in `route()` checks every split-scope answer after the handler returns.
- A 4xx passes through unchanged. Those answers are about the caller's own input: their coin, address,
  PSBT or stamp.
- A 5xx passes through only if its text is one of the fixed public texts: the busy answer or lookup
  unavailable.
- Any other 5xx becomes `the split service cannot reach its nodes right now, please try again later`,
  keeping its status code. The original text goes to the operator log with the path and status.
- Two 4xx answers carry node text today, so they change. A node error inside a coin check becomes a 502,
  not a 422. The dust refusal on broadcast (a 422) drops the node's raw reply under the split token.

The operator token keeps the full texts.

## Not in this note

- The front's own allowlist and its connection cap to the daemon (the daemon already caps connections).
- The front's identity and session design for public swaps.
- Submit's adversarial test suite and review. Submit is unchanged here apart from the barrier in Decision 7, but the scoped token is what that
  suite tests against: a changed output, an extra input, a swapped or duplicated marker, a changed
  sequence or locktime, a non-ALL sighash on any input, a PSBT for another job or another scope, and a
  resubmit after cancel or after expiry.

## Tests

- The split token gets 403 on every route outside the surface, including `/events`, the page and its
  assets, `/status` and `/split/markers`; the operator token keeps every route.
- With `SWAP_SPLIT_TOKEN_FILE` unset, the split-scope behaviour is absent and the existing suite passes
  unchanged; with the two tokens equal, the daemon does not start.
- Cross-scope access to jobs and scans is refused.
- A public reservation expires after its window, a failed Submit keeps it, and the cap holds under a
  flood of Builds while an operator Build still succeeds.
- A pool persisted before the change loads.
- Under the split token with no Electrum server, the lookup refuses and the node sees no `scantxoutset`.
- Stamps: a missing, short, stale, replayed or other-body stamp is refused; a valid one passes; the
  operator token needs none; the fixed test vector holds.
- Under the split token: a funding-wallet pre-fork coin, a post-fork coin and a marker reserved by
  another job are each refused with the same answer and with no marker reserved. Under the operator
  token the marker is refused and a hot-wallet SHA-Coin still splits (#314). A public build plus submit
  of an operator coin never reaches `walletprocesspsbt`.
- Under the split token an unreachable node or Electrum server gives the generic answer, with no host
  in it; the operator token gets the detail.

## Order of work

Four changes, each with its tests: (1) the scoped token, `/split/status` and scope isolation; (2) the
public reservation window and cap; (3) Electrum-only lookup under the split token; (4) proof of work,
together with the front that computes it; (5) the coin rules and public error texts (Decisions 7 and 8),
before any split token is issued.
