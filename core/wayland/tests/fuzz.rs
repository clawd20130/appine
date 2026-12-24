//! Zero-dependency, deterministic Wayland Wire + Structure-Aware Stateful Fuzzer for `appine-wayland`.
//!
//! Environment variables:
//! - `APPINE_WAYLAND_FUZZ_SEED`: 64-bit decimal or `0x`-prefixed hex seed (default: `0x5eed_cafe_1234_5678`).
//! - `APPINE_WAYLAND_FUZZ_STEPS`: step count per fuzz layer (default: fast ~1–2 s CI budget).
//!
//! Any failure prints the exact seed and 1-command reproduction invocation.

mod common;

#[path = "fuzz/harness.rs"]
mod harness;
#[path = "fuzz/prng.rs"]
mod prng;
#[path = "fuzz/regressions.rs"]
mod regressions;
#[path = "fuzz/stateful_actions.rs"]
mod stateful_actions;
#[path = "fuzz/stateful_fuzz.rs"]
mod stateful_fuzz;
#[path = "fuzz/wire_fuzz.rs"]
mod wire_fuzz;

const DEFAULT_SEED: u64 = 0x5eed_cafe_1234_5678;
const DEFAULT_WIRE_CODEC_STEPS: usize = 4_000;
const DEFAULT_LIVE_TRANSPORT_STEPS: usize = 600;
const DEFAULT_STATEFUL_STEPS: usize = 1_500;

fn parse_seed() -> u64 {
    match std::env::var("APPINE_WAYLAND_FUZZ_SEED") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16)
                    .unwrap_or_else(|e| panic!("invalid hex APPINE_WAYLAND_FUZZ_SEED={raw:?}: {e}"))
            } else {
                trimmed
                    .parse::<u64>()
                    .unwrap_or_else(|e| panic!("invalid APPINE_WAYLAND_FUZZ_SEED={raw:?}: {e}"))
            }
        }
        Err(_) => DEFAULT_SEED,
    }
}

fn parse_steps(default: usize) -> usize {
    match std::env::var("APPINE_WAYLAND_FUZZ_STEPS") {
        Ok(raw) => raw
            .trim()
            .parse::<usize>()
            .unwrap_or_else(|e| panic!("invalid APPINE_WAYLAND_FUZZ_STEPS={raw:?}: {e}"))
            .max(1),
        Err(_) => default,
    }
}

/// Prints a 1-command reproducer to stderr if `f` panics before resuming unwinding.
fn run_with_repro(test_name: &str, seed: u64, steps: usize, f: impl FnOnce()) {
    struct ReproGuard<'a> {
        test_name: &'a str,
        seed: u64,
        steps: usize,
        completed: bool,
    }

    impl Drop for ReproGuard<'_> {
        fn drop(&mut self) {
            if !self.completed {
                eprintln!(
                    "\n[wayland-fuzz] FAILED! Reproduce with:\n  \
                     APPINE_WAYLAND_FUZZ_SEED=0x{:016x} APPINE_WAYLAND_FUZZ_STEPS={} \
                     cargo test -p appine-wayland --test fuzz {} -- --nocapture\n",
                    self.seed, self.steps, self.test_name
                );
            }
        }
    }

    let mut guard = ReproGuard {
        test_name,
        seed,
        steps,
        completed: false,
    };
    f();
    guard.completed = true;
}

#[test]
fn fuzz_layer_a_wire_codec() {
    let seed = parse_seed();
    let steps = parse_steps(DEFAULT_WIRE_CODEC_STEPS);
    run_with_repro("fuzz_layer_a_wire_codec", seed, steps, || {
        wire_fuzz::fuzz_wire_codec(seed, steps);
    });
}

#[test]
fn fuzz_layer_a_live_transport() {
    let seed = parse_seed();
    let steps = parse_steps(DEFAULT_LIVE_TRANSPORT_STEPS);
    run_with_repro("fuzz_layer_a_live_transport", seed, steps, || {
        wire_fuzz::fuzz_live_transport(seed, steps);
    });
}

#[test]
fn fuzz_layer_b_stateful_protocol() {
    let seed = parse_seed();
    let steps = parse_steps(DEFAULT_STATEFUL_STEPS);
    run_with_repro("fuzz_layer_b_stateful_protocol", seed, steps, || {
        stateful_fuzz::fuzz_stateful_protocol(seed, steps);
    });
}

#[test]
fn fuzz_layer_b_stateful_dmabuf() {
    let seed = parse_seed();
    let steps = parse_steps(DEFAULT_STATEFUL_STEPS);
    run_with_repro("fuzz_layer_b_stateful_dmabuf", seed, steps, || {
        stateful_fuzz::fuzz_stateful_dmabuf(seed, steps);
    });
}

#[test]
fn fuzz_targeted_adversarial_regressions() {
    regressions::run_all();
}
