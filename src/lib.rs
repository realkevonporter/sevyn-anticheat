//! Sevyn Anti-Cheat & Online — first real increment: the verification core.
//!
//! The pitch is no kernel driver and no DRM (docs/SPEC.md). What replaces
//! them is making cheating *provable* instead of trying to make the client
//! trustworthy:
//!
//! - [`Sim`]: a deterministic fixed-point simulation (i64 millimetres,
//!   integer math only — bit-identical on every platform, which float sims
//!   are not). Server and client run the same sim from the same inputs.
//! - Server-authoritative validation ([`validate_input`]): the server
//!   accepts only inputs, never positions. Speed, teleport, fire-rate and
//!   input-rate violations are rejected with named reasons.
//! - [`Replay`]: every tick's state is folded into a SHA-256 hash chain.
//!   A replay is inputs + chain; verification re-simulates and compares.
//!   Tampering with any input or state breaks the chain at that tick —
//!   deterministically, which is what makes ban appeals with replay
//!   evidence possible: the player sees exactly what the server saw.
//! - [`BehaviorAnalyzer`]: statistical detection over aim/reaction samples
//!   (snap-angle velocity, reaction-time floor) with published thresholds.
//! - Signed-build manifest verification ([`verify_build_manifest`]): file
//!   hashes checked against a manifest; a modified client binary is named.
//!
//! Honest limits: no identity/lobby/matchmaking/voice services here yet
//! (Sevyn ID + self-hostable services are the spec's next layer), no
//! cheat-intelligence network effect (EAC sees 200+ games of samples — the
//! trailing axis), and behavioral thresholds are starting values that need
//! real match data to tune. DMA/AI-aimbot arms race is permanent
//! operations, not a feature. Nothing here runs in Ring 0, ever.

pub mod online;
pub mod sha256;

use sha256::sha256;

/// Fixed-point scale: positions in millimetres, velocities mm/tick.
pub const TICK_RATE: u32 = 60;
pub const MAX_SPEED_MM_PER_TICK: i64 = 120; // 7.2 m/s sprint at 60Hz
pub const WORLD_BOUND_MM: i64 = 500_000; // 500 m half-extent

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlayerInput {
    /// Desired move direction, milli-units (-1000..=1000 per axis).
    pub move_x: i32,
    pub move_z: i32,
    /// Aim yaw/pitch in millidegrees.
    pub yaw_mdeg: i32,
    pub pitch_mdeg: i32,
    pub fire: bool,
    pub jump: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlayerState {
    pub x_mm: i64,
    pub y_mm: i64,
    pub z_mm: i64,
    pub vy_mm_per_tick: i64,
    pub yaw_mdeg: i32,
    pub pitch_mdeg: i32,
    pub shots_fired: u32,
    pub last_shot_tick: u64,
}

/// Deterministic simulation. Integer math only: same inputs -> same state
/// on every platform, forever. This is the property replay verification
/// stands on.
pub struct Sim {
    pub players: Vec<PlayerState>,
    pub tick: u64,
}

impl Sim {
    pub fn new(player_count: usize) -> Self {
        Sim {
            players: vec![PlayerState::default(); player_count],
            tick: 0,
        }
    }

    pub fn step(&mut self, inputs: &[PlayerInput]) {
        assert_eq!(inputs.len(), self.players.len());
        for (state, input) in self.players.iter_mut().zip(inputs.iter()) {
            // Normalize move vector in integer space (approx: clamp length).
            let mut mx = input.move_x.clamp(-1000, 1000) as i64;
            let mut mz = input.move_z.clamp(-1000, 1000) as i64;
            let len_sq = mx * mx + mz * mz;
            if len_sq > 1_000_000 {
                // Integer sqrt approximation via f64 would break cross-
                // platform determinism guarantees we want to *prove*, so
                // use integer Newton iteration.
                let len = isqrt(len_sq as u64) as i64;
                mx = mx * 1000 / len;
                mz = mz * 1000 / len;
            }
            state.x_mm = (state.x_mm + mx * MAX_SPEED_MM_PER_TICK / 1000)
                .clamp(-WORLD_BOUND_MM, WORLD_BOUND_MM);
            state.z_mm = (state.z_mm + mz * MAX_SPEED_MM_PER_TICK / 1000)
                .clamp(-WORLD_BOUND_MM, WORLD_BOUND_MM);
            // Gravity + jump (integer).
            if input.jump && state.y_mm == 0 {
                state.vy_mm_per_tick = 90;
            }
            state.vy_mm_per_tick -= 5; // ~ gravity per tick
            state.y_mm += state.vy_mm_per_tick;
            if state.y_mm <= 0 {
                state.y_mm = 0;
                state.vy_mm_per_tick = 0;
            }
            state.yaw_mdeg = input.yaw_mdeg;
            state.pitch_mdeg = input.pitch_mdeg.clamp(-89_000, 89_000);
            if input.fire {
                state.shots_fired += 1;
                state.last_shot_tick = self.tick;
            }
        }
        self.tick += 1;
    }

    /// Canonical state bytes for hashing.
    pub fn state_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.players.len() * 48);
        out.extend_from_slice(&self.tick.to_le_bytes());
        for p in &self.players {
            out.extend_from_slice(&p.x_mm.to_le_bytes());
            out.extend_from_slice(&p.y_mm.to_le_bytes());
            out.extend_from_slice(&p.z_mm.to_le_bytes());
            out.extend_from_slice(&p.vy_mm_per_tick.to_le_bytes());
            out.extend_from_slice(&p.yaw_mdeg.to_le_bytes());
            out.extend_from_slice(&p.pitch_mdeg.to_le_bytes());
            out.extend_from_slice(&p.shots_fired.to_le_bytes());
        }
        out
    }
}

fn isqrt(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

// ------------------------------------------------- server-side validation

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    /// Move vector beyond physical limits (speedhack attempt).
    ImpossibleMoveVector { magnitude_milli: i64 },
    /// Firing faster than the weapon allows.
    FireRateExceeded {
        ticks_since_last: u64,
        min_ticks: u64,
    },
    /// Aim snapped faster than a human hand (per-tick delta cap; the
    /// statistical layer handles subtler cases).
    ImpossibleAimSnap { delta_mdeg: i32 },
    /// Input claimed for a tick the server has already passed / far future.
    TickOutOfWindow { claimed: u64, server_tick: u64 },
}

pub struct ValidationRules {
    pub min_ticks_between_shots: u64,
    pub max_aim_delta_mdeg_per_tick: i32,
    pub tick_window: u64,
}

impl Default for ValidationRules {
    fn default() -> Self {
        ValidationRules {
            min_ticks_between_shots: 6,          // 10 shots/sec max
            max_aim_delta_mdeg_per_tick: 45_000, // 45°/tick = 2700°/s
            tick_window: 30,
        }
    }
}

/// Validate one player's input against server state. The server simulates
/// from inputs only — a client claiming a position is simply not a message
/// type that exists.
pub fn validate_input(
    state: &PlayerState,
    input: &PlayerInput,
    claimed_tick: u64,
    server_tick: u64,
    rules: &ValidationRules,
) -> Result<(), Violation> {
    if claimed_tick > server_tick + rules.tick_window
        || claimed_tick + rules.tick_window < server_tick
    {
        return Err(Violation::TickOutOfWindow {
            claimed: claimed_tick,
            server_tick,
        });
    }
    let magnitude = isqrt(
        (input.move_x as i64 * input.move_x as i64 + input.move_z as i64 * input.move_z as i64)
            as u64,
    ) as i64;
    // Small tolerance for analog-stick rounding.
    if magnitude > 1010 {
        return Err(Violation::ImpossibleMoveVector {
            magnitude_milli: magnitude,
        });
    }
    let yaw_delta = (input.yaw_mdeg - state.yaw_mdeg).abs();
    let pitch_delta = (input.pitch_mdeg - state.pitch_mdeg).abs();
    let delta = yaw_delta.max(pitch_delta);
    if delta > rules.max_aim_delta_mdeg_per_tick && server_tick > 0 {
        return Err(Violation::ImpossibleAimSnap { delta_mdeg: delta });
    }
    if input.fire && state.shots_fired > 0 {
        let since = server_tick.saturating_sub(state.last_shot_tick);
        if since < rules.min_ticks_between_shots {
            return Err(Violation::FireRateExceeded {
                ticks_since_last: since,
                min_ticks: rules.min_ticks_between_shots,
            });
        }
    }
    Ok(())
}

// ------------------------------------------------------------------- replay

/// A replay: initial player count, per-tick inputs, and the SHA-256 hash
/// chain over states. Verification re-simulates from inputs and compares
/// every link.
#[derive(Clone, Debug)]
pub struct Replay {
    pub player_count: usize,
    pub inputs: Vec<Vec<PlayerInput>>,
    /// chain[t] = SHA256(chain[t-1] || state_bytes after tick t)
    pub chain: Vec<[u8; 32]>,
}

impl Replay {
    /// Record a match from an input stream.
    pub fn record(player_count: usize, inputs: Vec<Vec<PlayerInput>>) -> Replay {
        let mut sim = Sim::new(player_count);
        let mut chain = Vec::with_capacity(inputs.len());
        let mut prev = [0u8; 32];
        for tick_inputs in &inputs {
            sim.step(tick_inputs);
            let mut buf = prev.to_vec();
            buf.extend_from_slice(&sim.state_bytes());
            prev = sha256(&buf);
            chain.push(prev);
        }
        Replay {
            player_count,
            inputs,
            chain,
        }
    }

    /// Verify by re-simulation. Ok(()) if every link matches; Err(tick) at
    /// the first tick where the chain diverges — the exact moment of
    /// tampering, shown to the player in an appeal.
    pub fn verify(&self) -> Result<(), u64> {
        if self.inputs.len() != self.chain.len() {
            return Err(self.inputs.len().min(self.chain.len()) as u64);
        }
        let mut sim = Sim::new(self.player_count);
        let mut prev = [0u8; 32];
        for (t, tick_inputs) in self.inputs.iter().enumerate() {
            if tick_inputs.len() != self.player_count {
                return Err(t as u64);
            }
            sim.step(tick_inputs);
            let mut buf = prev.to_vec();
            buf.extend_from_slice(&sim.state_bytes());
            prev = sha256(&buf);
            if prev != self.chain[t] {
                return Err(t as u64);
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------- behavioral analysis

#[derive(Clone, Copy, Debug)]
pub struct AimSample {
    pub tick: u64,
    pub yaw_mdeg: i32,
    pub pitch_mdeg: i32,
    pub fired: bool,
    /// Ticks between target becoming visible and the shot (server-measured).
    pub reaction_ticks: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub struct BehaviorReport {
    pub samples: usize,
    pub max_aim_velocity_deg_per_sec: f64,
    pub snap_shots: usize,         // shots within 1 tick of a >15° snap
    pub subhuman_reactions: usize, // reactions < 100ms (6 ticks @60Hz)
    pub flagged: bool,
    pub reasons: Vec<String>,
}

/// Statistical detection with published thresholds. Starting values — real
/// match data tunes these; the point is the pipeline is transparent and
/// every flag carries its evidence.
pub struct BehaviorAnalyzer {
    pub snap_threshold_deg: f64,
    pub snap_shot_limit: usize,
    pub reaction_floor_ticks: u32,
    pub reaction_limit: usize,
}

impl Default for BehaviorAnalyzer {
    fn default() -> Self {
        BehaviorAnalyzer {
            snap_threshold_deg: 15.0,
            snap_shot_limit: 3,
            reaction_floor_ticks: 6, // 100 ms — below reliable human reaction
            reaction_limit: 3,
        }
    }
}

impl BehaviorAnalyzer {
    pub fn analyze(&self, samples: &[AimSample]) -> BehaviorReport {
        let mut report = BehaviorReport {
            samples: samples.len(),
            ..Default::default()
        };
        for pair in samples.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            let dt_ticks = b.tick.saturating_sub(a.tick).max(1) as f64;
            let dyaw = (b.yaw_mdeg - a.yaw_mdeg) as f64 / 1000.0;
            let dpitch = (b.pitch_mdeg - a.pitch_mdeg) as f64 / 1000.0;
            let angle = (dyaw * dyaw + dpitch * dpitch).sqrt();
            let velocity = angle / dt_ticks * TICK_RATE as f64;
            if velocity > report.max_aim_velocity_deg_per_sec {
                report.max_aim_velocity_deg_per_sec = velocity;
            }
            if b.fired && angle > self.snap_threshold_deg && dt_ticks <= 1.0 {
                report.snap_shots += 1;
            }
        }
        for s in samples {
            if let Some(r) = s.reaction_ticks {
                if r < self.reaction_floor_ticks {
                    report.subhuman_reactions += 1;
                }
            }
        }
        if report.snap_shots >= self.snap_shot_limit {
            report.flagged = true;
            report.reasons.push(format!(
                "{} snap shots (>{}° in one tick, limit {})",
                report.snap_shots, self.snap_threshold_deg, self.snap_shot_limit
            ));
        }
        if report.subhuman_reactions >= self.reaction_limit {
            report.flagged = true;
            report.reasons.push(format!(
                "{} sub-{}ms reactions (limit {})",
                report.subhuman_reactions,
                self.reaction_floor_ticks * 1000 / TICK_RATE,
                self.reaction_limit
            ));
        }
        report
    }
}

// ------------------------------------------------------------ build manifest

/// Verify files against a signed-build manifest: lines of
/// `<sha256-hex>  <path>`. Returns the list of mismatched/missing paths.
/// (Signature over the manifest itself is Sevyn ID's job; this is the
/// hash-checking core.)
pub fn verify_build_manifest(
    manifest: &str,
    read_file: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Vec<String> {
    let mut bad = Vec::new();
    for line in manifest.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((expected_hex, path)) = line.split_once("  ") else {
            bad.push(format!("malformed manifest line: {line}"));
            continue;
        };
        match read_file(path.trim()) {
            Some(bytes) => {
                if sha256::to_hex(&sha256(&bytes)) != expected_hex.trim() {
                    bad.push(path.trim().to_string());
                }
            }
            None => bad.push(format!("{} (missing)", path.trim())),
        }
    }
    bad
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scripted_inputs(ticks: usize, players: usize) -> Vec<Vec<PlayerInput>> {
        (0..ticks)
            .map(|t| {
                (0..players)
                    .map(|p| PlayerInput {
                        move_x: if (t / 30 + p) % 2 == 0 { 700 } else { -700 },
                        move_z: 500,
                        yaw_mdeg: (t as i32 * 100 + p as i32 * 1000) % 360_000,
                        pitch_mdeg: 0,
                        fire: t % 10 == 0,
                        jump: t == 50,
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn honest_replay_verifies() {
        let replay = Replay::record(4, scripted_inputs(600, 4));
        assert_eq!(replay.verify(), Ok(()));
    }

    #[test]
    fn tampered_input_fails_at_exact_tick() {
        let mut replay = Replay::record(2, scripted_inputs(300, 2));
        replay.inputs[150][0].move_x = -1000; // rewrite history
        assert_eq!(replay.verify(), Err(150));
    }

    #[test]
    fn tampered_chain_fails() {
        let mut replay = Replay::record(2, scripted_inputs(100, 2));
        replay.chain[42][0] ^= 0xff;
        assert_eq!(replay.verify(), Err(42));
    }

    #[test]
    fn sim_is_deterministic() {
        let inputs = scripted_inputs(600, 4);
        let run = || {
            let mut sim = Sim::new(4);
            for tick in &inputs {
                sim.step(tick);
            }
            sim.state_bytes()
        };
        assert_eq!(run(), run());
    }

    #[test]
    fn validation_catches_speedhack_firerate_and_snap() {
        let rules = ValidationRules::default();
        let mut state = PlayerState::default();
        // Speedhack: move vector magnitude 2000 milli.
        let speed = PlayerInput {
            move_x: 2000,
            ..Default::default()
        };
        assert!(matches!(
            validate_input(&state, &speed, 10, 10, &rules),
            Err(Violation::ImpossibleMoveVector { .. })
        ));
        // Legit input passes.
        let legit = PlayerInput {
            move_x: 707,
            move_z: 707,
            yaw_mdeg: 5_000,
            ..Default::default()
        };
        assert!(validate_input(&state, &legit, 10, 10, &rules).is_ok());
        // Fire rate.
        state.shots_fired = 1;
        state.last_shot_tick = 100;
        state.yaw_mdeg = 5_000;
        let firing = PlayerInput {
            yaw_mdeg: 5_000,
            fire: true,
            ..Default::default()
        };
        assert!(matches!(
            validate_input(&state, &firing, 102, 102, &rules),
            Err(Violation::FireRateExceeded { .. })
        ));
        assert!(validate_input(&state, &firing, 110, 110, &rules).is_ok());
        // Aim snap 90° in one tick.
        let snap = PlayerInput {
            yaw_mdeg: 95_000,
            ..Default::default()
        };
        assert!(matches!(
            validate_input(&state, &snap, 110, 110, &rules),
            Err(Violation::ImpossibleAimSnap { .. })
        ));
        // Tick window.
        assert!(matches!(
            validate_input(&state, &legit, 10_000, 110, &rules),
            Err(Violation::TickOutOfWindow { .. })
        ));
    }

    #[test]
    fn behavioral_flags_aimbot_not_human() {
        let analyzer = BehaviorAnalyzer::default();
        // Aimbot: instant 40° snaps onto targets, fires same tick,
        // 2-tick reactions.
        let mut bot = Vec::new();
        for i in 0..10u64 {
            bot.push(AimSample {
                tick: i * 30,
                yaw_mdeg: 0,
                pitch_mdeg: 0,
                fired: false,
                reaction_ticks: None,
            });
            bot.push(AimSample {
                tick: i * 30 + 1,
                yaw_mdeg: 40_000,
                pitch_mdeg: 5_000,
                fired: true,
                reaction_ticks: Some(2),
            });
        }
        let report = analyzer.analyze(&bot);
        assert!(report.flagged, "aimbot not flagged: {report:?}");
        assert!(!report.reasons.is_empty());

        // Human: smooth tracking, ~250ms reactions.
        let human: Vec<AimSample> = (0..300u64)
            .map(|t| AimSample {
                tick: t,
                yaw_mdeg: (t as i32) * 300, // 18°/s tracking
                pitch_mdeg: ((t as f64 * 0.1).sin() * 2000.0) as i32,
                fired: t % 60 == 0,
                reaction_ticks: if t % 60 == 0 { Some(15) } else { None },
            })
            .collect();
        let report = analyzer.analyze(&human);
        assert!(!report.flagged, "human flagged: {report:?}");
    }

    #[test]
    fn build_manifest_verification() {
        let files: std::collections::HashMap<&str, Vec<u8>> = [
            ("bin/game", b"binary-v1".to_vec()),
            ("data/pak", b"assets".to_vec()),
        ]
        .into_iter()
        .collect();
        let manifest = format!(
            "{}  bin/game\n{}  data/pak\n",
            sha256::to_hex(&sha256(b"binary-v1")),
            sha256::to_hex(&sha256(b"assets"))
        );
        let read = |p: &str| files.get(p).cloned();
        assert!(verify_build_manifest(&manifest, &read).is_empty());
        // Modified binary is named.
        let tampered = |p: &str| {
            if p == "bin/game" {
                Some(b"binary-HACKED".to_vec())
            } else {
                files.get(p).cloned()
            }
        };
        assert_eq!(
            verify_build_manifest(&manifest, &tampered),
            vec!["bin/game".to_string()]
        );
    }
}
