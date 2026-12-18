//! The arithmetic of the time types, against the same in plain integers.
use std::time::Duration;

use spacepackets::time::{UnixTime, cds, cds::CdsBase, cuc};

use crate::Take;

const PS_PER_DAY: u128 = 86_400 * 1_000_000_000_000;

fn unix(data: &mut Take) -> UnixTime {
    let secs = i64::from(i32::from_be_bytes(data.bytes()));
    UnixTime::new(secs, u32::from_be_bytes(data.bytes()) % 1_000_000_000)
}

fn nanos(time: UnixTime) -> i128 {
    i128::from(time.as_secs()) * 1_000_000_000 + i128::from(time.subsec_nanos())
}

/// The time of a CDS stamp in picoseconds, and the picoseconds in its smallest unit.
fn cds_ps(time: &impl CdsBase) -> (u128, u128) {
    use cds::SubmillisPrecision::*;
    let unit = match time.submillis_precision() {
        Microseconds => 1_000_000,
        Picoseconds => 1,
        _ => 1_000_000_000,
    };
    let of_day = u128::from(time.ms_of_day()) * 1_000_000_000 + u128::from(time.submillis()) * unit;
    let days = u128::from(time.ccsds_days_as_u32());
    (days * PS_PER_DAY + of_day, unit)
}

fn is_valid(time: &impl CdsBase) -> bool {
    let (_, unit) = cds_ps(time);
    time.ms_of_day() < 86_400_000 && u128::from(time.submillis()) * unit < 1_000_000_000
}

fn cds_sum(before: &impl CdsBase, after: &impl CdsBase, days: u128, duration: Duration) {
    let (start, unit) = cds_ps(before);
    let added = duration.as_nanos() * 1000 / unit * unit;
    let expected = (start + added) % (days * PS_PER_DAY);
    assert_eq!(
        cds_ps(after).0,
        expected,
        "sum of a CDS time and {duration:?}"
    );
}

/// Fuzz target for the comparison, difference and sum of Unix times, and the sum of CDS and CUC
/// times with a duration.
pub fn time_math(data: &[u8]) {
    let mut data = Take(data);
    let kind = data.byte() % 4;
    let secs = match data.byte() {
        0xff => u64::from_be_bytes(data.bytes()) >> 24,
        _ => u64::from(u32::from_be_bytes(data.bytes())),
    };
    let duration = Duration::new(secs, u32::from_be_bytes(data.bytes()) % 1_000_000_000);
    match kind {
        0 => {
            let (a, b) = (unix(&mut data), unix(&mut data));
            assert_eq!(a.cmp(&b), nanos(a).cmp(&nanos(b)));
            let difference = (a - b).unwrap();
            let millis = difference.duration_absolute.as_millis() as i128
                * if difference.positive_duration { 1 } else { -1 };
            let off = nanos(a) - nanos(b) - millis * 1_000_000;
            assert!(off.abs() < 1_000_000, "a difference is off by 1 ms or more");
            // Longer durations are stated to panic.
            if secs <= u64::from(u32::MAX) {
                let expected = nanos(a) + duration.as_nanos() as i128;
                assert_eq!(
                    nanos(a + duration),
                    expected,
                    "sum of {a:?} and {duration:?}"
                );
            }
        }
        1 => {
            let bytes = data.bytes::<12>();
            if let Ok(time) = cds::CdsTime::from_bytes_with_u16_days(&bytes)
                && is_valid(&time)
            {
                cds_sum(&time, &(time + duration), 1 << 16, duration);
                let mut other = time;
                other += duration;
                assert_eq!(other, time + duration);
            }
        }
        2 => {
            let bytes = data.bytes::<12>();
            if let Ok(time) = cds::CdsTime::from_bytes_with_u24_days(&bytes)
                && is_valid(&time)
            {
                cds_sum(&time, &(time + duration), 1 << 24, duration);
            }
        }
        _ => {
            use spacepackets::time::TimeReader;
            let Ok(time) = cuc::CucTime::from_bytes(&data.bytes::<8>()) else {
                return;
            };
            let mut sum = time;
            sum += duration;
            let bits = 8 * time.fractions().resolution() as u32;
            let units = |t: &cuc::CucTime| {
                (u128::from(t.counter()) << bits) + u128::from(t.fractions().counter())
            };
            let added = (duration.as_nanos() << bits) / 1_000_000_000;
            let expected =
                (units(&time) + added) % (1 << (bits + 8 * u32::from(time.counter_width())));
            assert_eq!(units(&sum), expected, "sum of {time:?} and {duration:?}");
            assert_eq!(
                (time + duration).counter_width(),
                time.counter_width(),
                "the sum has another width"
            );
        }
    }
}
