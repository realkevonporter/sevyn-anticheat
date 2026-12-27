//! Round 2: replay forensics + online services core (ratings,
//! matchmaking, session tokens, leaderboards, report triage).
//!
//! Design stance, same as round 1: server-side, deterministic, appealable.
//! No kernel driver, no client trust. Session tokens are HMAC-SHA256 over
//! our own SHA-256 (constant-time compare); ratings are Glicko-style
//! (rating + deviation, so new players move fast and veterans are stable);
//! matchmaking widens its rating window the longer a player waits, which
//! is the honest queue-time/fairness tradeoff made explicit.

use crate::sha256::{sha256, to_hex};
use crate::{PlayerInput, Replay};

// ------------------------------------------------------------ replay forensics
#[derive(Clone, Debug, PartialEq)]
pub struct ReplayDiff {
    /// First tick where inputs differ, if any.
    pub first_input_divergence: Option<u64>,
    /// First tick where hash chains differ, if any.
    pub first_chain_divergence: Option<u64>,
    pub ticks_compared: usize,
    pub inputs_differing: usize,
}

/// Compare two replays of (allegedly) the same match: where did they
/// diverge, in inputs and in state chain? The appeal/forensics tool.
pub fn diff_replays(a: &Replay, b: &Replay) -> ReplayDiff {
    let ticks = a.inputs.len().min(b.inputs.len());
    let mut first_input = None;
    let mut differing = 0usize;
    for t in 0..ticks {
        if a.inputs[t] != b.inputs[t] {
            if first_input.is_none() {
                first_input = Some(t as u64);
            }
            differing += a.inputs[t]
                .iter()
                .zip(b.inputs[t].iter())
                .filter(|(x, y)| x != y)
                .count();
        }
    }
    let first_chain = (0..ticks)
        .find(|&t| a.chain[t] != b.chain[t])
        .map(|t| t as u64);
    ReplayDiff {
        first_input_divergence: first_input,
        first_chain_divergence: first_chain,
        ticks_compared: ticks,
        inputs_differing: differing,
    }
}

/// Input-stream statistics a reviewer checks first: impossible-input rate
/// (full-deflection snap reversals), fire-rate, idle fraction.
#[derive(Clone, Debug, Default)]
pub struct InputStats {
    pub ticks: usize,
    pub fire_ticks: usize,
    pub idle_ticks: usize,
    pub snap_reversals: usize,
}

pub fn input_stats(inputs: &[Vec<PlayerInput>], player: usize) -> InputStats {
    let mut stats = InputStats {
        ticks: inputs.len(),
        ..Default::default()
    };
    let mut prev: Option<PlayerInput> = None;
    for tick in inputs {
        let Some(&input) = tick.get(player) else {
            continue;
        };
        if input.fire {
            stats.fire_ticks += 1;
        }
        if input.move_x == 0 && input.move_z == 0 && !input.fire && !input.jump {
            stats.idle_ticks += 1;
        }
        if let Some(p) = prev {
            // Yaw snap > 90 degrees in one tick while firing: inhuman.
            if input.fire && (input.yaw_mdeg - p.yaw_mdeg).abs() > 90_000 {
                stats.snap_reversals += 1;
            }
        }
        prev = Some(input);
    }
    stats
}

// ------------------------------------------------------------ ratings (Glicko-style)
#[derive(Clone, Copy, Debug)]
pub struct Rating {
    pub rating: f64,
    /// Rating deviation: uncertainty. New players start high.
    pub deviation: f64,
    pub games: u32,
}

impl Default for Rating {
    fn default() -> Self {
        Rating {
            rating: 1500.0,
            deviation: 350.0,
            games: 0,
        }
    }
}

impl Rating {
    /// Conservative skill estimate used for matchmaking/leaderboards.
    pub fn conservative(&self) -> f64 {
        self.rating - 2.0 * self.deviation
    }
    fn g(deviation: f64) -> f64 {
        let q = std::f64::consts::LN_10 / 400.0;
        1.0 / (1.0 + 3.0 * q * q * deviation * deviation / std::f64::consts::PI.powi(2)).sqrt()
    }
    /// Expected score vs an opponent (0..1).
    pub fn expected(&self, opponent: &Rating) -> f64 {
        1.0 / (1.0
            + 10f64.powf(-Self::g(opponent.deviation) * (self.rating - opponent.rating) / 400.0))
    }
    /// Glicko-1 update for one game. `score` 1 win, 0.5 draw, 0 loss.
    pub fn update(&mut self, opponent: &Rating, score: f64) {
        let q = std::f64::consts::LN_10 / 400.0;
        let g = Self::g(opponent.deviation);
        let e = self.expected(opponent);
        let d2 = 1.0 / (q * q * g * g * e * (1.0 - e));
        let denom = 1.0 / (self.deviation * self.deviation) + 1.0 / d2;
        self.rating += (q / denom) * g * (score - e);
        self.deviation = (1.0 / denom).sqrt().clamp(30.0, 350.0);
        self.games += 1;
    }
    /// Deviation grows while inactive (returning players are uncertain).
    pub fn decay_deviation(&mut self, idle_periods: f64) {
        let c = 34.6; // Glicko constant: ~100 RD over a rating period scale
        self.deviation = (self.deviation.powi(2) + c * c * idle_periods)
            .sqrt()
            .min(350.0);
    }
}

// ------------------------------------------------------------ matchmaking
#[derive(Clone, Debug)]
pub struct QueueEntry {
    pub player_id: String,
    pub rating: Rating,
    pub queued_at_s: u64,
}

#[derive(Clone, Debug)]
pub struct MatchPair {
    pub a: String,
    pub b: String,
    pub rating_gap: f64,
}

/// Rating window grows with wait: 100 + 25/second, capped at 800.
pub fn rating_window(waited_s: u64) -> f64 {
    (100.0 + 25.0 * waited_s as f64).min(800.0)
}

/// Greedy pairing: longest-waiting player first, matched with the closest
/// rating inside their (wait-widened) window. Unmatched stay queued.
pub fn matchmake(queue: &[QueueEntry], now_s: u64) -> (Vec<MatchPair>, Vec<String>) {
    let mut remaining: Vec<&QueueEntry> = queue.iter().collect();
    remaining.sort_by_key(|e| e.queued_at_s);
    let mut pairs = Vec::new();
    let mut i = 0;
    while i < remaining.len() {
        let entry = remaining[i];
        let window = rating_window(now_s.saturating_sub(entry.queued_at_s));
        let mut best: Option<(usize, f64)> = None;
        for (j, other) in remaining.iter().enumerate() {
            if j == i {
                continue;
            }
            let gap = (entry.rating.rating - other.rating.rating).abs();
            if gap <= window && best.is_none_or(|(_, g)| gap < g) {
                best = Some((j, gap));
            }
        }
        match best {
            Some((j, gap)) => {
                let other = remaining[j];
                pairs.push(MatchPair {
                    a: entry.player_id.clone(),
                    b: other.player_id.clone(),
                    rating_gap: gap,
                });
                // Remove higher index first.
                let (hi, lo) = if j > i { (j, i) } else { (i, j) };
                remaining.remove(hi);
                remaining.remove(lo);
            }
            None => i += 1,
        }
    }
    (
        pairs,
        remaining.iter().map(|e| e.player_id.clone()).collect(),
    )
}

// ------------------------------------------------------------ session tokens
/// HMAC-SHA256 (RFC 2104) over the in-crate SHA-256.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&sha256(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = key_block
        .iter()
        .map(|b| b ^ 0x36)
        .chain(message.iter().copied())
        .collect();
    let outer: Vec<u8> = key_block
        .iter()
        .map(|b| b ^ 0x5c)
        .chain(sha256(&inner).iter().copied())
        .collect();
    sha256(&outer)
}

/// Issue a session token: `player_id.expiry_unix.hmac_hex`.
/// The server secret never leaves the server; clients only carry this.
pub fn issue_token(secret: &[u8], player_id: &str, expiry_unix: u64) -> String {
    let payload = format!("{player_id}.{expiry_unix}");
    format!(
        "{payload}.{}",
        to_hex(&hmac_sha256(secret, payload.as_bytes()))
    )
}

pub fn verify_token(secret: &[u8], token: &str, now_unix: u64) -> Result<String, String> {
    let parts: Vec<&str> = token.rsplitn(2, '.').collect();
    if parts.len() != 2 {
        return Err("malformed token".into());
    }
    let (signature, payload) = (parts[0], parts[1]);
    let expected = to_hex(&hmac_sha256(secret, payload.as_bytes()));
    // Constant-time compare.
    let (a, b) = (signature.as_bytes(), expected.as_bytes());
    if a.len() != b.len() {
        return Err("bad signature".into());
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    if diff != 0 {
        return Err("bad signature".into());
    }
    let (player, expiry) = payload.rsplit_once('.').ok_or("malformed payload")?;
    let expiry: u64 = expiry.parse().map_err(|_| "bad expiry")?;
    if now_unix > expiry {
        return Err("token expired".into());
    }
    Ok(player.to_string())
}

// ------------------------------------------------------------ leaderboard + reports
#[derive(Clone, Debug, Default)]
pub struct Leaderboard {
    pub season: u32,
    entries: Vec<(String, Rating)>,
}

impl Leaderboard {
    pub fn new(season: u32) -> Self {
        Leaderboard {
            season,
            entries: Vec::new(),
        }
    }
    pub fn record(&mut self, player_id: &str, rating: Rating) {
        if let Some(e) = self.entries.iter_mut().find(|(id, _)| id == player_id) {
            e.1 = rating;
        } else {
            self.entries.push((player_id.to_string(), rating));
        }
    }
    /// Top N by conservative rating (uncertain newcomers don't top boards).
    pub fn top(&self, n: usize) -> Vec<(String, f64)> {
        let mut sorted: Vec<(String, f64)> = self
            .entries
            .iter()
            .map(|(id, r)| (id.clone(), r.conservative()))
            .collect();
        sorted.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        sorted.truncate(n);
        sorted
    }
    pub fn rank_of(&self, player_id: &str) -> Option<usize> {
        self.top(self.entries.len())
            .iter()
            .position(|(id, _)| id == player_id)
            .map(|i| i + 1)
    }
}

#[derive(Clone, Debug)]
pub struct PlayerReport {
    pub reporter: String,
    pub accused: String,
    pub category: String, // "aimbot" | "wallhack" | "griefing" | other
    pub replay_tick: Option<u64>,
    pub reporter_trust: f64, // 0..1, from past report accuracy
}

/// Triage score: category severity x reporter trust x evidence bonus.
/// Higher = review first. Deterministic and explainable to moderators.
pub fn triage_score(report: &PlayerReport) -> f64 {
    let severity = match report.category.as_str() {
        "aimbot" | "wallhack" => 3.0,
        "speedhack" => 2.5,
        "griefing" => 1.0,
        _ => 0.5,
    };
    let evidence = if report.replay_tick.is_some() {
        1.5
    } else {
        1.0
    };
    severity * report.reporter_trust.clamp(0.0, 1.0) * evidence
}

pub fn triage_queue(reports: &[PlayerReport]) -> Vec<(String, f64)> {
    let mut scored: Vec<(String, f64)> = reports
        .iter()
        .map(|r| (r.accused.clone(), triage_score(r)))
        .collect();
    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    scored
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(ticks: usize, fire_from: Option<usize>) -> Vec<Vec<PlayerInput>> {
        (0..ticks)
            .map(|t| {
                vec![PlayerInput {
                    move_x: 500,
                    move_z: 0,
                    yaw_mdeg: t as i32 * 100,
                    pitch_mdeg: 0,
                    fire: fire_from.is_some_and(|f| t >= f),
                    jump: false,
                }]
            })
            .collect()
    }

    #[test]
    fn replay_diff_pinpoints_divergence() {
        let a = Replay::record(1, inputs(100, None));
        let mut tampered = inputs(100, None);
        tampered[42][0].move_x = -500;
        let b = Replay::record(1, tampered);
        let diff = diff_replays(&a, &b);
        assert_eq!(diff.first_input_divergence, Some(42));
        assert_eq!(diff.first_chain_divergence, Some(42));
        assert_eq!(diff.inputs_differing, 1);
        let same = diff_replays(&a, &a);
        assert_eq!(same.first_input_divergence, None);
    }

    #[test]
    fn ratings_move_and_deviation_shrinks() {
        let mut newbie = Rating::default();
        let veteran = Rating {
            rating: 2000.0,
            deviation: 60.0,
            games: 200,
        };
        assert!(newbie.expected(&veteran) < 0.1);
        let before = newbie.rating;
        newbie.update(&veteran, 1.0); // upset win
        eprintln!(
            "upset: {before:.0} -> {:.0}, RD {:.0}",
            newbie.rating, newbie.deviation
        );
        assert!(newbie.rating > before + 50.0);
        assert!(newbie.deviation < 350.0);
        // Even match, expected result: small move.
        let mut a = Rating {
            rating: 1600.0,
            deviation: 80.0,
            games: 50,
        };
        let b = Rating {
            rating: 1600.0,
            deviation: 80.0,
            games: 50,
        };
        a.update(&b, 1.0);
        assert!(a.rating > 1600.0 && a.rating < 1650.0);
        let mut idle = Rating {
            rating: 1600.0,
            deviation: 60.0,
            games: 50,
        };
        idle.decay_deviation(10.0);
        assert!(idle.deviation > 60.0);
    }

    #[test]
    fn matchmaking_pairs_close_ratings_and_widens() {
        let entry = |id: &str, rating: f64, at: u64| QueueEntry {
            player_id: id.into(),
            rating: Rating {
                rating,
                deviation: 80.0,
                games: 50,
            },
            queued_at_s: at,
        };
        let queue = vec![
            entry("a", 1500.0, 0),
            entry("b", 1520.0, 5),
            entry("c", 2400.0, 0),
        ];
        let (pairs, waiting) = matchmake(&queue, 10);
        assert_eq!(pairs.len(), 1);
        assert_eq!(waiting, vec!["c".to_string()]);
        // After a long wait the window widens enough to match c with someone.
        let queue2 = vec![entry("c", 2400.0, 0), entry("d", 1800.0, 0)];
        let (pairs2, _) = matchmake(&queue2, 60);
        assert_eq!(pairs2.len(), 1);
        assert_eq!(rating_window(0), 100.0);
        assert_eq!(rating_window(10_000), 800.0);
    }

    #[test]
    fn session_tokens_verify_expire_and_reject_tamper() {
        // RFC 4231 test case 1 for HMAC-SHA-256.
        let mac = hmac_sha256(&[0x0b; 20], b"Hi There");
        assert_eq!(
            to_hex(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        let token = issue_token(b"server-secret", "kevon", 2_000_000_000);
        assert_eq!(
            verify_token(b"server-secret", &token, 1_900_000_000).unwrap(),
            "kevon"
        );
        assert!(verify_token(b"server-secret", &token, 2_100_000_000).is_err());
        assert!(verify_token(b"wrong-secret", &token, 1_900_000_000).is_err());
        let tampered = token.replacen("kevon", "admin", 1);
        assert!(verify_token(b"server-secret", &tampered, 1_900_000_000).is_err());
    }

    #[test]
    fn leaderboard_and_triage() {
        let mut board = Leaderboard::new(3);
        board.record(
            "vet",
            Rating {
                rating: 2100.0,
                deviation: 50.0,
                games: 300,
            },
        );
        board.record(
            "newbie",
            Rating {
                rating: 2200.0,
                deviation: 340.0,
                games: 2,
            },
        );
        board.record(
            "mid",
            Rating {
                rating: 1700.0,
                deviation: 70.0,
                games: 80,
            },
        );
        let top = board.top(3);
        assert_eq!(
            top[0].0, "vet",
            "conservative rating keeps uncertain newbie off top"
        );
        assert_eq!(board.rank_of("mid"), Some(2));
        let reports = vec![
            PlayerReport {
                reporter: "r1".into(),
                accused: "griefer".into(),
                category: "griefing".into(),
                replay_tick: None,
                reporter_trust: 0.9,
            },
            PlayerReport {
                reporter: "r2".into(),
                accused: "aimer".into(),
                category: "aimbot".into(),
                replay_tick: Some(1234),
                reporter_trust: 0.8,
            },
        ];
        let queue = triage_queue(&reports);
        assert_eq!(queue[0].0, "aimer");
        assert!(queue[0].1 > queue[1].1);
    }

    #[test]
    fn input_stats_flags_snaps() {
        let mut stream = inputs(60, Some(10));
        stream[30][0].yaw_mdeg += 180_000; // snap while firing
        let stats = input_stats(&stream, 0);
        assert_eq!(stats.fire_ticks, 50);
        assert!(stats.snap_reversals >= 1);
    }
}
