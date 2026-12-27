# Sevyn Anti-Cheat & Online

Sevyn ID + deterministic replay verification replacing EOS/Easy Anti-Cheat/Denuvo — no kernel driver, no DRM. Part of SevynOS / Sevyn Engine.

> "Anything that needs a license, we make an open-source to replace it."
> — "and make it better."
> — Kevon Porter, 2026-12-26

> "With this approach, we can have SevynOS as a beacon of hope in the gaming
> space, open, play our games on any machine, no lock-in."
> — Kevon Porter, 2026-12-26

**Replaces:** Epic Online Services (free but proprietary-hosted), Easy Anti-Cheat / BattlEye (kernel-level), Denuvo (per-title DRM)
**Status:** Building — verification core implemented (deterministic sim, replay hash chain, validation, behavioral); services layer next

## Better, measurably

Zero Ring-0 third-party code, native on open OSes (kernel anti-cheat is the #1 blocker for gaming there), self-hostable lobbies/matchmaking/voice, transparent ban appeals with replay evidence.

**Trails today:** Cheat-intelligence network effect (EAC sees 200+ games of samples), DMA/AI-aimbot arms race. Server-side detection + Sevyn-device attestation is the durable answer; this is permanent operations, not a feature.

## Approach

- **Identity:** Sevyn ID. **Services:** self-hostable lobbies/matchmaking/voice (WebRTC/Opus) — no hosted dependency that can be revoked.
- **Verification:** server-authoritative simulation + deterministic replay verification (the engine's determinism pays off here), signed builds, behavioral/statistical detection.
- **No kernel driver, no DRM — that is the pitch.** Appeals are transparent, with replay evidence shown to the player.

## Implemented increment (2026-12-26)

The verification core in `src/lib.rs`, built on making cheating
*provable* rather than making the client trustworthy:

- Deterministic fixed-point simulation (integer math only — bit-identical
  everywhere).
- Server-authoritative validation: clients send inputs, never positions;
  speedhack move vectors, fire-rate, impossible aim snaps and tick-window
  abuse are rejected with named violations.
- Hash-chained replays (own SHA-256, FIPS vectors in tests): verification
  re-simulates and reports the exact tick where a tampered replay
  diverges — the evidence a player sees in a ban appeal.
- Behavioral analysis with published thresholds (snap shots, sub-100ms
  reactions); flags carry reasons. Aimbot fixture flags, human fixture
  doesn't.
- Signed-build manifest hash verification.

No kernel driver, no DRM — that is the pitch. Honest limits: no
identity/lobby/matchmaking/voice yet, no cheat-intelligence network
effect (the trailing axis), thresholds need real match data to tune.

## Proof criteria

- Online-city proof: replay-verified match, detection pipeline, published ban/appeal process.
- Replay hash identity across platforms; a tampered replay fails verification deterministically.
- Self-hosting proof: a third party runs the full stack from this repo with no Sevyn-operated service.

## Program rules

1. The open replacement is the deliverable. Licensed integration is not
   planned; any exception requires Kevon's explicit word.
2. "Better" is measurable, not a slogan — it appears above with numbers,
   and the trailing axis is stated just as plainly.
3. Adopting a genuinely open library (MIT/Apache/BSD/zlib/CC0) satisfies
   the principle. Source-available-but-restricted does not.
4. No binary blobs, no patent-pool codecs as load-bearing paths, no
   hosted-service dependencies that can be revoked, no kernel anti-cheat.
5. Built properly: no shims, no approximation labeled as the real
   technique. Quality tiers for performance are proper engineering;
   faking a system is not.
6. Adaptive by default: quality knobs + tier budgets + frame-cost
   reporting for the engine's adaptive runtime, so games run playable
   and honest on any machine.

Full spec: [docs/SPEC.md](docs/SPEC.md). Contributing:
[CONTRIBUTING.md](CONTRIBUTING.md) (DCO sign-off, no CLA).

Part of [SevynOS](https://github.com/realkevonporter/sevynos) /
[Sevyn Engine](https://github.com/realkevonporter/sevyn-game-engine).
Sister replacement repos live under
[github.com/realkevonporter](https://github.com/realkevonporter) with the
`sevyn-` prefix.

## Round 2 (2026-12-27): replay forensics + online services core

`src/online.rs` — replay diffing (first input/chain divergence tick pinpointed
for appeals), input statistics (snap-reversal detection), Glicko-style ratings
(rating + deviation; conservative estimate for matchmaking/leaderboards),
matchmaking with wait-widened rating windows (100 + 25/s, capped 800),
HMAC-SHA256 session tokens (verified against RFC 4231 test vector;
constant-time compare, expiry, tamper rejection), seasonal leaderboards, and
report triage scoring. Still no kernel driver, still server-side and
appealable. 14 tests.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE). Adopted open libraries keep
their own licenses, recorded where they are adopted.
