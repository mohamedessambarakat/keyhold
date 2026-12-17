//! How long since the user last touched the keyboard or mouse anywhere on the computer.
//! Auto-lock uses this, so the vault locks when the user walks away even while agents keep
//! working, and stays open while the user works in other apps alongside an agent.

use std::time::Duration;

#[cfg(windows)]
pub fn system_idle() -> Option<Duration> {
    #[repr(C)]
    struct LastInputInfo {
        cb_size: u32,
        dw_time: u32,
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetLastInputInfo(plii: *mut LastInputInfo) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetTickCount() -> u32;
    }
    let mut info = LastInputInfo { cb_size: std::mem::size_of::<LastInputInfo>() as u32, dw_time: 0 };
    // SAFETY: `info` is a valid, correctly sized LASTINPUTINFO for the duration of the call.
    let ok = unsafe { GetLastInputInfo(&mut info) } != 0;
    if !ok {
        return None;
    }
    // SAFETY: GetTickCount has no preconditions. Both values wrap every ~49 days together.
    let now = unsafe { GetTickCount() };
    Some(Duration::from_millis(u64::from(now.wrapping_sub(info.dw_time))))
}

#[cfg(target_os = "macos")]
pub fn system_idle() -> Option<Duration> {
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGEventSourceSecondsSinceLastEventType(state: i32, event_type: u32) -> f64;
    }
    const COMBINED_SESSION_STATE: i32 = 0;
    const ANY_INPUT_EVENT: u32 = u32::MAX;
    // SAFETY: plain C function taking two integers, no pointers.
    let secs = unsafe { CGEventSourceSecondsSinceLastEventType(COMBINED_SESSION_STATE, ANY_INPUT_EVENT) };
    (secs.is_finite() && secs >= 0.0).then(|| Duration::from_secs_f64(secs))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn system_idle() -> Option<Duration> {
    None
}

/// A gap this much longer than the auto-lock loop's tick means the computer was asleep:
/// the loop can't run then, but the wall clock keeps going.
const SLEEP_GAP: Duration = Duration::from_secs(20);

/// Whether the computer slept between two ticks of a loop that wakes every `tick`, given
/// how much wall-clock time passed (`None` when the clock went backwards).
pub fn slept(wall_elapsed: Option<Duration>, tick: Duration) -> bool {
    wall_elapsed.is_some_and(|e| e > tick + SLEEP_GAP)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(any(windows, target_os = "macos"))]
    fn system_idle_time_is_available() {
        let idle = system_idle().expect("the OS reports input idle time");
        // Sanity bound: less than a year.
        assert!(idle.as_secs() < 365 * 24 * 3600);
    }

    #[test]
    fn a_long_wall_clock_gap_counts_as_sleep() {
        let tick = Duration::from_secs(2);
        assert!(!slept(Some(Duration::from_secs(2)), tick));
        assert!(!slept(Some(Duration::from_secs(15)), tick), "a busy machine running late isn't asleep");
        assert!(slept(Some(Duration::from_secs(60)), tick));
        assert!(slept(Some(Duration::from_secs(8 * 3600)), tick));
        assert!(!slept(None, tick), "the clock set back isn't sleep");
    }
}
