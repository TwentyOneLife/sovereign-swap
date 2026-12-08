//! Proof of work on the public split calls that cost work (design 0037 Decision 6).
//!
//! Under the split token, `POST /split/scan`, `/split/classify` and `/split/build` carry a header
//! `X-Split-Pow: <t>:<nonce>`. The stamp is valid when SHA-256 over the preimage below has at least the
//! current number of leading zero bits, `<t>` is within [`WINDOW_SECS`] of the daemon's clock, and the
//! same digest was not accepted in the last [`REPLAY_SECS`]. The preimage binds the method, the path and
//! the body, so a stamp cannot be reused for another request.

use std::collections::{HashSet, VecDeque};

use sha2::{Digest, Sha256};

/// The domain separator at the start of every preimage.
const DOMAIN: &[u8] = b"sovereign-swap split pow v1";

/// Leading zero bits a stamp needs while no public reservation is held: 65,536 hashes expected, about
/// half a second in a browser's WebCrypto on a desktop (measured, design 0037 Decision 6).
pub const BASE_BITS: u32 = 16;

/// Bits added as the public cap fills: one per quarter of the cap in use, so at most `BASE_BITS + 4`.
pub const RAMP_BITS: u32 = 4;

/// How far a stamp's time may be from the daemon's clock, either way.
pub const WINDOW_SECS: u64 = 120;

/// How long an accepted digest is remembered, so it cannot be replayed. Twice the window: a stamp
/// older than this is stale anyway.
pub const REPLAY_SECS: u64 = 2 * WINDOW_SECS;

/// The most digests remembered at once. When full, a stamped request is refused as busy rather than
/// forgetting a digest that could then be replayed.
pub const REPLAY_MAX: usize = 100_000;

/// The longest nonce accepted.
const MAX_NONCE_LEN: usize = 32;

/// Whether a split-scope request on `method` `path` needs a stamp: the calls that cost the daemon work.
pub fn needs_stamp(method: &str, path: &str) -> bool {
    method == "POST" && matches!(path, "/split/scan" | "/split/classify" | "/split/build")
}

/// The difficulty for `public_reserved` public reservations under a public cap of `public_cap`.
pub fn bits_for(public_reserved: usize, public_cap: usize) -> u32 {
    let cap = public_cap.max(1);
    let ramp = (RAMP_BITS as usize).saturating_mul(public_reserved) / cap;
    BASE_BITS + ramp.min(RAMP_BITS as usize) as u32
}

/// The preimage of a stamp (design 0037 Decision 6, amended): domain, method, path, time, the SHA-256
/// of the body, nonce, separated by a zero byte, the nonce last.
pub fn preimage(method: &str, path: &str, t: &str, body: &[u8], nonce: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(DOMAIN.len() + method.len() + path.len() + t.len() + 32 + 40);
    for part in [DOMAIN, method.as_bytes(), path.as_bytes(), t.as_bytes()] {
        p.extend_from_slice(part);
        p.push(0);
    }
    p.extend_from_slice(&Sha256::digest(body));
    p.push(0);
    p.extend_from_slice(nonce.as_bytes());
    p
}

/// SHA-256 over the stamp's preimage.
pub fn digest(method: &str, path: &str, t: &str, body: &[u8], nonce: &str) -> [u8; 32] {
    Sha256::digest(preimage(method, path, t, body, nonce)).into()
}

/// Leading zero bits of `d`, counted from the first byte's top bit.
pub fn leading_zero_bits(d: &[u8; 32]) -> u32 {
    let mut n = 0;
    for b in d {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

/// Splits a header value into `(t, t as text, nonce)`. `t` is decimal without leading zeros; the nonce
/// is 1 to 32 characters from `0-9a-z`. Anything else is `None`.
fn parse(header: &str) -> Option<(u64, &str, &str)> {
    let (t_text, nonce) = header.split_once(':')?;
    let t: u64 = t_text.parse().ok()?;
    if t.to_string() != t_text {
        return None;
    }
    let nonce_ok = !nonce.is_empty()
        && nonce.len() <= MAX_NONCE_LEN
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase());
    nonce_ok.then_some((t, t_text, nonce))
}

/// Finds a stamp for a request: what a client does. For tests and for clients other than the browser
/// front; `bits` above about 24 takes long.
pub fn mine(method: &str, path: &str, body: &[u8], t: u64, bits: u32) -> String {
    let t_text = t.to_string();
    let mut n: u64 = 0;
    loop {
        let nonce = format!("{n:x}");
        if leading_zero_bits(&digest(method, path, &t_text, body, &nonce)) >= bits {
            return format!("{t_text}:{nonce}");
        }
        n += 1;
    }
}

/// Why a stamp was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No header, or one that does not parse.
    Missing,
    /// Fewer leading zero bits than the current difficulty, or made for another request.
    Short,
    /// Its time is outside the window around the daemon's clock.
    Stale,
    /// The same digest was accepted within the replay window.
    Replayed,
    /// The replay memory is full.
    Busy,
}

impl Refusal {
    /// The message a client is shown.
    pub fn message(&self) -> &'static str {
        match self {
            Refusal::Missing => "this call needs a proof-of-work stamp (X-Split-Pow)",
            Refusal::Short => "the proof-of-work stamp does not meet the current difficulty",
            Refusal::Stale => "the proof-of-work stamp is too old or too far ahead",
            Refusal::Replayed => "the proof-of-work stamp was already used",
            Refusal::Busy => "the split service is busy, try again in a few minutes",
        }
    }
}

/// The digests accepted in the last [`REPLAY_SECS`], oldest first.
#[derive(Default)]
pub struct ReplayGuard {
    order: VecDeque<(u64, [u8; 32])>,
    seen: HashSet<[u8; 32]>,
}

impl ReplayGuard {
    /// Checks the stamp `header` on a request and, if valid, remembers its digest.
    pub fn check(
        &mut self,
        header: Option<&str>,
        method: &str,
        path: &str,
        body: &[u8],
        now: u64,
        bits: u32,
    ) -> Result<(), Refusal> {
        let (t, t_text, nonce) = header.and_then(parse).ok_or(Refusal::Missing)?;
        if t.abs_diff(now) > WINDOW_SECS {
            return Err(Refusal::Stale);
        }
        let d = digest(method, path, t_text, body, nonce);
        if leading_zero_bits(&d) < bits {
            return Err(Refusal::Short);
        }
        while self
            .order
            .front()
            .is_some_and(|(at, _)| now.saturating_sub(*at) > REPLAY_SECS)
        {
            let (_, old) = self.order.pop_front().expect("checked above");
            self.seen.remove(&old);
        }
        if self.seen.contains(&d) {
            return Err(Refusal::Replayed);
        }
        if self.seen.len() >= REPLAY_MAX {
            return Err(Refusal::Busy);
        }
        self.seen.insert(d);
        self.order.push_back((now, d));
        Ok(())
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &[u8] = br#"{"sha_coins":[],"dest":""}"#;

    fn hex(d: &[u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The fixed vector the front's tests check too (computed independently with Python's hashlib).
    #[test]
    fn the_stamp_matches_the_fixed_vector() {
        let d = digest("POST", "/split/build", "1765180000", BODY, "0");
        assert_eq!(
            hex(&d),
            "30bb5aa0ada8722391f918906789c99cc41ce1f03aaa7b8d2ce81b41878bb0e3"
        );
        assert_eq!(leading_zero_bits(&d), 2);
        let d = digest("POST", "/split/build", "1765180000", BODY, "11cf");
        assert_eq!(
            hex(&d),
            "00072ee24113240dc34553b58ab459c0776836940416774350ebe7e09c9b204f"
        );
        assert_eq!(leading_zero_bits(&d), 13);
    }

    #[test]
    fn leading_zero_bits_counts_from_the_top() {
        let mut d = [0u8; 32];
        assert_eq!(leading_zero_bits(&d), 256);
        d[0] = 0x80;
        assert_eq!(leading_zero_bits(&d), 0);
        d[0] = 0;
        d[2] = 0x01;
        assert_eq!(leading_zero_bits(&d), 23);
    }

    #[test]
    fn difficulty_ramps_one_bit_per_quarter_of_the_cap() {
        assert_eq!(bits_for(0, 25), 16);
        assert_eq!(bits_for(6, 25), 16);
        assert_eq!(bits_for(7, 25), 17);
        assert_eq!(bits_for(13, 25), 18);
        assert_eq!(bits_for(25, 25), 20);
        assert_eq!(bits_for(99, 25), 20, "never above base + ramp");
        assert_eq!(bits_for(0, 0), 16, "an empty pool");
    }

    #[test]
    fn only_the_costly_public_calls_need_a_stamp() {
        for p in ["/split/scan", "/split/classify", "/split/build"] {
            assert!(needs_stamp("POST", p));
            assert!(!needs_stamp("GET", p));
        }
        for p in [
            "/split/submit",
            "/split/cancel",
            "/split/verify",
            "/split/status",
        ] {
            assert!(!needs_stamp("POST", p));
        }
    }

    #[test]
    fn a_stamp_is_refused_when_missing_malformed_short_stale_replayed_or_for_another_request() {
        let now = 1_765_180_000;
        let mut g = ReplayGuard::default();
        let check = |g: &mut ReplayGuard, h: Option<&str>, body: &[u8], now| {
            g.check(h, "POST", "/split/build", body, now, 8)
        };
        assert_eq!(check(&mut g, None, BODY, now), Err(Refusal::Missing));
        for bad in [
            "",
            "1765180000",
            "1765180000:",
            "01765180000:1",
            "x:1",
            "1765180000:ABC",
            "1765180000:a-b",
            &format!("1765180000:{}", "a".repeat(33)),
        ] {
            assert_eq!(
                check(&mut g, Some(bad), BODY, now),
                Err(Refusal::Missing),
                "{bad:?}"
            );
        }
        let good = mine("POST", "/split/build", BODY, now, 8);
        // Another body, path or method: the digest changes, so the work does not hold (1 in 256 it
        // would by chance at 8 bits; this stamp is checked not to).
        assert_eq!(check(&mut g, Some(&good), b"{}", now), Err(Refusal::Short));
        assert_eq!(
            g.check(Some(&good), "POST", "/split/scan", BODY, now, 8),
            Err(Refusal::Short)
        );
        // Stale either way.
        let old = mine("POST", "/split/build", BODY, now - WINDOW_SECS - 1, 8);
        assert_eq!(check(&mut g, Some(&old), BODY, now), Err(Refusal::Stale));
        let ahead = mine("POST", "/split/build", BODY, now + WINDOW_SECS + 1, 8);
        assert_eq!(check(&mut g, Some(&ahead), BODY, now), Err(Refusal::Stale));
        // Short against a higher difficulty.
        let weak = mine("POST", "/split/build", BODY, now, 1);
        let (_, nonce) = weak.split_once(':').unwrap();
        let bits = leading_zero_bits(&digest(
            "POST",
            "/split/build",
            &now.to_string(),
            BODY,
            nonce,
        ));
        assert_eq!(
            g.check(Some(&weak), "POST", "/split/build", BODY, now, bits + 1),
            Err(Refusal::Short)
        );
        // Valid once, then replayed, until the replay window has passed.
        assert_eq!(check(&mut g, Some(&good), BODY, now), Ok(()));
        assert_eq!(
            check(&mut g, Some(&good), BODY, now + 1),
            Err(Refusal::Replayed)
        );
        assert_eq!(g.len(), 1);
    }

    #[test]
    fn a_full_replay_memory_refuses_as_busy() {
        let now = 1_765_180_000;
        let mut g = ReplayGuard::default();
        // At zero bits any well-formed stamp holds, so the memory fills with distinct digests.
        for n in 0..REPLAY_MAX {
            let h = format!("{now}:{n:x}");
            assert_eq!(
                g.check(Some(&h), "POST", "/split/build", BODY, now, 0),
                Ok(())
            );
        }
        let h = format!("{now}:{:x}", REPLAY_MAX);
        assert_eq!(
            g.check(Some(&h), "POST", "/split/build", BODY, now, 0),
            Err(Refusal::Busy)
        );
    }

    #[test]
    fn the_replay_memory_forgets_by_age() {
        let now = 1_765_180_000;
        let mut g = ReplayGuard::default();
        let a = mine("POST", "/split/build", BODY, now, 4);
        assert_eq!(
            g.check(Some(&a), "POST", "/split/build", BODY, now, 4),
            Ok(())
        );
        let later = now + REPLAY_SECS + 1;
        let b = mine("POST", "/split/build", BODY, later, 4);
        assert_eq!(
            g.check(Some(&b), "POST", "/split/build", BODY, later, 4),
            Ok(())
        );
        assert_eq!(g.len(), 1, "the first digest was pruned");
    }
}
