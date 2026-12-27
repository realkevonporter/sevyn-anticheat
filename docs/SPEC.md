# Sevyn Anti-Cheat & Online — Specification

**Replaces:** Epic Online Services (free but proprietary-hosted), Easy Anti-Cheat / BattlEye (kernel-level), Denuvo (per-title DRM)
**Status:** Planned — with Sevyn Engine online/networking maturity
**Size:** L + XL operations
**Sequence:** With Sevyn Engine networking step (prediction, dedicated servers).

## Principle

> "Anything that needs a license, we make an open-source to replace it."
> — "and make it better." — Kevon Porter, 2026-12-26

The open replacement is the deliverable, never the licensed integration.
"Better" means measurably better on named axes in the proof criteria,
with the trailing axis stated honestly and a plan to close it.

## Better axis

Zero Ring-0 third-party code, native on open OSes (kernel anti-cheat is the #1 blocker for gaming there), self-hostable lobbies/matchmaking/voice, transparent ban appeals with replay evidence.

## Trailing axis

Cheat-intelligence network effect (EAC sees 200+ games of samples), DMA/AI-aimbot arms race. Server-side detection + Sevyn-device attestation is the durable answer; this is permanent operations, not a feature.

## Approach

- **Identity:** Sevyn ID. **Services:** self-hostable lobbies/matchmaking/voice (WebRTC/Opus) — no hosted dependency that can be revoked.
- **Verification:** server-authoritative simulation + deterministic replay verification (the engine's determinism pays off here), signed builds, behavioral/statistical detection.
- **No kernel driver, no DRM — that is the pitch.** Appeals are transparent, with replay evidence shown to the player.

## Proof criteria

- Online-city proof: replay-verified match, detection pipeline, published ban/appeal process.
- Replay hash identity across platforms; a tampered replay fails verification deterministically.
- Self-hosting proof: a third party runs the full stack from this repo with no Sevyn-operated service.

## Refused shortcuts

- No licensed SDK, binary blob, or hosted service as a load-bearing path.
- No approximation labeled as the real technique; honest partials are
  labeled with their limits.
- No silent quality degradation: adaptive tiers are declared, measured,
  and published.
- No copied licensed code, assets, models, weights, or text. Original
  work and genuinely open libraries only, with provenance recorded.

## Relation to Sevyn Engine / SevynOS

This replacement serves the Sevyn Engine AAA roadmap (God of War /
GTA-class capability) and the adaptive-runtime commitment: same game
package, any machine, no lock-in, resolution and quality decided
automatically from measured device capability. A system is not done
until it exposes quality knobs to the adaptive layer and holds its tier
budgets on more than the reference machine.
