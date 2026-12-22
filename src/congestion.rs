//! Congestion control for HTTP/3: how fast each connection may send.
//!
//! Cubic takes every lost packet for a full queue and slows down. That is right for most links,
//! but on those that lose packets for other reasons, such as bad radio reception, it becomes
//! very slow.
//!
//! [`Adaptive`] starts with Cubic. If packets keep getting lost although Cubic has slowed down
//! several times, it tries [`Measured`] once, and keeps it only if that is clearly faster
//! without losing a larger share of the packets. Random loss does not depend on the speed, so a
//! larger share means that the link is overloaded, at the cost of everyone who uses it.
//!
//! The BBR of `quinn` is no alternative: on a 100 Mbit/s link, it lost more than half of its
//! packets and left nothing for other connections.

use crate::config::CongestionControl;
use quinn::congestion::{Controller, ControllerFactory, Cubic, CubicConfig};
use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::debug;

/// How often Cubic must slow down before the alternative is tried
const REDUCTIONS: u32 = 5;
/// Round trips to find the speed of the link before the first measurement
const WARM_UP: u32 = 16;
/// Round trips in one measurement, which covers two probing cycles
const MEASURE: u32 = 16;
/// How much faster than Cubic the alternative must be at first
const MIN_GAIN: f64 = 1.25;

pub fn factory(kind: CongestionControl) -> Arc<dyn ControllerFactory + Send + Sync> {
    match kind {
        CongestionControl::Adaptive => Arc::new(AdaptiveFactory),
        CongestionControl::Cubic => Arc::new(CubicConfig::default()),
    }
}

struct AdaptiveFactory;

impl ControllerFactory for AdaptiveFactory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Adaptive {
            cubic: Cubic::new(Arc::new(CubicConfig::default()), now, mtu),
            phase: Phase::Cubic { reductions: 0, last: now },
            meter: Meter::default(),
            mtu,
        })
    }
}

/// Measures speed and loss while there is enough to send
#[derive(Clone, Copy, Debug, Default)]
struct Meter {
    delivered: u64,
    lost: u64,
    time: Duration,
    last_ack: Option<Instant>,
}

impl Meter {
    fn on_ack(&mut self, now: Instant, bytes: u64, app_limited: bool, rtt: Duration) {
        let gap = self.last_ack.replace(now).map(|last| now.duration_since(last));
        // A long gap is a pause between transfers.
        if let Some(gap) = gap
            && !app_limited
            && gap <= rtt * 4
        {
            self.time += gap;
            self.delivered += bytes;
        }
    }

    /// Bytes per second
    fn speed(&self) -> f64 {
        self.delivered as f64 / self.time.as_secs_f64().max(1e-6)
    }

    fn loss(&self) -> f64 {
        self.lost as f64 / (self.delivered + self.lost).max(1) as f64
    }

    /// Whether what `self` measured is worth using instead of Cubic
    fn beats(&self, cubic: &Meter, gain: f64) -> bool {
        // Few packets are lost during a measurement, so the shares are not exact.
        self.speed() >= cubic.speed() * gain && self.loss() <= cubic.loss() * 1.5 + 0.01
    }
}

/// Sends as fast as packets have recently arrived, and regularly tries a little more, like BBR.
/// Slows down only if more packets are lost than usual on this link.
#[derive(Clone, Debug)]
struct Measured {
    window: u64,
    mtu: u64,
    /// Share of packets that this link loses regardless of the speed
    usual_loss: f64,
    /// Bytes per second that arrived in recent rounds
    speeds: [f64; Self::CYCLE.len()],
    round: usize,
    /// Still looking for the speed of the link, for this many rounds without much success
    searching: Option<u8>,
    round_start: Instant,
    delivered: u64,
    lost: u64,
    limited: bool,
}

impl Measured {
    /// Window in each round, relative to what fills the link: more, then less to empty the
    /// queue which that may have caused
    const CYCLE: [f64; 8] = [1.25, 0.8, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

    fn new(now: Instant, window: u64, mtu: u16, cubic: &Meter) -> Self {
        Self {
            window,
            mtu: mtu.into(),
            usual_loss: cubic.loss(),
            speeds: [0.0; Self::CYCLE.len()],
            round: 0,
            searching: Some(0),
            round_start: now,
            delivered: 0,
            lost: 0,
            limited: false,
        }
    }

    fn speed(&self) -> f64 {
        self.speeds.iter().copied().fold(0.0, f64::max)
    }

    fn on_ack(&mut self, now: Instant, bytes: u64, app_limited: bool, rtt: Duration, min_rtt: Duration) {
        self.delivered += bytes;
        self.limited |= app_limited;
        let elapsed = now.duration_since(self.round_start);
        if elapsed >= rtt && !elapsed.is_zero() {
            self.end_round(self.delivered as f64 / elapsed.as_secs_f64(), rtt, min_rtt);
            self.round_start = now;
            (self.delivered, self.lost, self.limited) = (0, 0, false);
        }
    }

    fn end_round(&mut self, speed: f64, rtt: Duration, min_rtt: Duration) {
        let before = self.speed();
        if self.limited && speed <= before {
            // Says nothing about the link
            return;
        }
        // A few packets more than usual can be chance.
        let expected = (self.delivered + self.lost) as f64 * (self.usual_loss * 1.5 + 0.02);
        let overloaded = self.lost as f64 > expected + (3 * self.mtu) as f64;

        self.round = (self.round + 1) % Self::CYCLE.len();
        self.speeds[self.round] = speed;
        if overloaded {
            // What arrived is all that the link can take.
            self.speeds = [speed * 0.9; Self::CYCLE.len()];
            self.searching = None;
            self.round = 1;
        } else if let Some(rounds) = &mut self.searching {
            *rounds = if speed > before * 1.25 { 0 } else { *rounds + 1 };
            if *rounds >= 3 {
                self.searching = None;
                self.round = 1;
            }
        }
        let gain = if self.searching.is_some() { 2.0 } else { Self::CYCLE[self.round] };
        // Tolerates varying delays, but only a short queue
        let rtt = rtt.min(min_rtt.mul_f64(1.25));
        self.window = ((self.speed() * rtt.as_secs_f64() * gain) as u64).max(4 * self.mtu);
    }

    fn on_loss(&mut self, now: Instant, bytes: u64, persistent: bool) {
        self.lost += bytes;
        if persistent {
            // Nothing arrived for a while: start over.
            let usual = Meter::default();
            let mtu = self.mtu as u16;
            *self = Self { usual_loss: self.usual_loss, ..Self::new(now, 4 * self.mtu, mtu, &usual) };
        }
    }
}

#[derive(Clone)]
enum Phase {
    Cubic {
        reductions: u32,
        last: Instant,
    },
    Measured {
        control: Measured,
        /// What Cubic achieved
        cubic: Meter,
        warm_up: bool,
        proven: bool,
        /// Bad measurements in a row that end it, as the first may come from finding the limit
        chances: u8,
    },
    /// Cubic from now on
    Settled,
}

#[derive(Clone)]
struct Adaptive {
    /// Paused while the alternative is used
    cubic: Cubic,
    phase: Phase,
    meter: Meter,
    mtu: u16,
}

impl Adaptive {
    fn try_alternative(&mut self, now: Instant) {
        debug!(
            "HTTP/3 connection keeps losing packets ({:.2}%), looking for more than {:.0} KB/s",
            self.meter.loss() * 100.0,
            self.meter.speed() / 1e3
        );
        let cubic = std::mem::take(&mut self.meter);
        let control = Measured::new(now, self.cubic.window(), self.mtu, &cubic);
        self.phase = Phase::Measured { control, cubic, warm_up: true, proven: false, chances: 2 };
    }

    /// Check the alternative after each measurement
    fn judge(&mut self, now: Instant, rtt: Duration) {
        let Phase::Measured { cubic, warm_up, proven, chances, .. } = &mut self.phase else { return };
        let rounds = if *warm_up { WARM_UP } else { MEASURE };
        // On very fast links, some round trips are too short to measure anything.
        if self.meter.time < (rtt * rounds).max(Duration::from_millis(100)) {
            return;
        }
        let meter = std::mem::take(&mut self.meter);
        self.meter.last_ack = meter.last_ack;
        if std::mem::take(warm_up) {
            return;
        }
        let first = !*proven;
        let gain = if first { MIN_GAIN } else { 1.0 };
        if meter.beats(cubic, gain) {
            (*proven, *chances) = (true, 2);
        } else if first && meter.speed() < cubic.speed() * gain {
            *chances = 0;
        } else {
            *chances -= 1;
        }
        let keep = *chances > 0;
        if first || !keep {
            debug!(
                "HTTP/3 connection {}: {:.0} KB/s with {:.2}% loss",
                if keep { "stays at the measured speed" } else { "returns to Cubic" },
                meter.speed() / 1e3,
                meter.loss() * 100.0
            );
        }
        if !keep {
            self.phase = Phase::Settled;
            // Starts a new growth period, and ignores what still gets lost from before.
            self.cubic.on_congestion_event(now, now, false, 0);
        }
    }
}

impl Controller for Adaptive {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.cubic.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        match &mut self.phase {
            Phase::Measured { control, .. } => {
                control.on_ack(now, bytes, app_limited, rtt.get(), rtt.min());
            }
            _ => self.cubic.on_ack(now, sent, bytes, app_limited, rtt),
        }
        if !matches!(self.phase, Phase::Settled) {
            self.meter.on_ack(now, bytes, app_limited, rtt.get());
            self.judge(now, rtt.get());
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.meter.lost += lost_bytes;
        if lost_bytes == 0 {
            // The network itself reports a full queue (ECN), so there is no need to guess.
            self.phase = Phase::Settled;
        }
        if let Phase::Measured { control, .. } = &mut self.phase {
            control.on_loss(now, lost_bytes, is_persistent_congestion);
            return;
        }
        self.cubic.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        if let Phase::Cubic { reductions, last } = &mut self.phase
            && (sent > *last || *reductions == 0)
        {
            *last = now;
            *reductions += 1;
            if *reductions <= 2 {
                // Until now, Cubic was still looking for the speed of the link, or losing the
                // packets that were too many.
                self.meter = Meter::default();
            } else if *reductions > REDUCTIONS && !self.meter.time.is_zero() {
                self.try_alternative(now);
            }
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.cubic.on_mtu_update(new_mtu);
        if let Phase::Measured { control, .. } = &mut self.phase {
            control.mtu = new_mtu.into();
        }
    }

    fn window(&self) -> u64 {
        match &self.phase {
            Phase::Measured { control, .. } => control.window,
            _ => self.cubic.window(),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.cubic.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meter(kb_per_second: u64, loss: f64) -> Meter {
        let delivered = kb_per_second * 1_000;
        let lost = (delivered as f64 * loss / (1.0 - loss)) as u64;
        Meter { delivered, lost, time: Duration::from_secs(1), last_ack: None }
    }

    #[test]
    fn the_alternative_must_be_faster_without_losing_more() {
        let cubic = meter(1_000, 0.01);
        assert!(meter(5_000, 0.01).beats(&cubic, MIN_GAIN));
        assert!(meter(5_000, 0.02).beats(&cubic, MIN_GAIN));
        assert!(!meter(5_000, 0.10).beats(&cubic, MIN_GAIN), "overloads the link");
        assert!(!meter(1_100, 0.01).beats(&cubic, MIN_GAIN), "hardly faster");
        assert!(meter(1_100, 0.01).beats(&cubic, 1.0));
        assert!(!meter(900, 0.0).beats(&cubic, 1.0));
    }

    /// Rounds of 20 ms on a link that delivers up to `capacity` bytes in each, loses `loss` of
    /// all packets and drops what exceeds the capacity. Returns the last windows.
    fn windows(capacity: u64, loss: f64) -> Vec<u64> {
        let (start, rtt) = (Instant::now(), Duration::from_millis(20));
        let mut control = Measured::new(start, 20_000, 1_200, &meter(1_000, loss));
        (1..200)
            .map(|round| {
                let lost = (control.window as f64 * loss) as u64;
                let arrived = (control.window - lost).min(capacity);
                control.on_loss(start, control.window - arrived, false);
                control.on_ack(start + rtt * round, arrived, false, rtt, rtt);
                control.window
            })
            .skip(100)
            .collect()
    }

    #[test]
    fn fills_links_that_lose_packets_without_flooding_them() {
        for loss in [0.0, 0.001, 0.01, 0.05] {
            for capacity in [50_000, 1_000_000, 50_000_000] {
                let windows = windows(capacity, loss);
                let average = windows.iter().sum::<u64>() / windows.len() as u64;
                assert!(average > capacity * 7 / 10, "{average} of {capacity} with {loss}");
                assert!(average < capacity * 12 / 10, "{average} of {capacity} with {loss}");
                assert!(*windows.iter().max().unwrap() < capacity * 14 / 10);
            }
        }
    }

    #[test]
    fn pauses_are_not_measured() {
        let (start, rtt) = (Instant::now(), Duration::from_millis(20));
        let at = |ms| start + Duration::from_millis(ms);
        let mut meter = Meter::default();
        meter.on_ack(at(0), 1_000, false, rtt);
        meter.on_ack(at(10), 1_000, false, rtt);
        meter.on_ack(at(5_000), 1_000, false, rtt);
        meter.on_ack(at(5_010), 1_000, true, rtt);
        meter.on_ack(at(5_020), 1_000, false, rtt);
        assert_eq!((meter.time, meter.delivered), (Duration::from_millis(20), 2_000));
    }
}
