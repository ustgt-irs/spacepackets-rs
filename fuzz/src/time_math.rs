//! The arithmetic of the time types, against the same in plain integers.
use std::time::Duration;

use spacepackets::time::{UnixTime, cds, cds::CdsBase, cuc};

use crate::FuzzInput;

const NANOS_PER_SECOND: u32 = 1_000_000_000;
const PICOSECONDS_PER_NANOSECOND: u128 = 1000;
const PICOSECONDS_PER_MILLISECOND: u128 = 1_000_000_000;
const MILLISECONDS_PER_DAY: u32 = 86_400_000;
const PICOSECONDS_PER_DAY: u128 = MILLISECONDS_PER_DAY as u128 * PICOSECONDS_PER_MILLISECOND;

fn unix_time_from_input(data: &mut FuzzInput) -> UnixTime {
    let secs = i64::from(i32::from_be_bytes(data.take_bytes()));
    UnixTime::new(
        secs,
        u32::from_be_bytes(data.take_bytes()) % NANOS_PER_SECOND,
    )
}

fn total_nanos(time: UnixTime) -> i128 {
    i128::from(time.as_secs()) * i128::from(NANOS_PER_SECOND) + i128::from(time.subsec_nanos())
}

/// The time of a CDS stamp in picoseconds, and the picoseconds in its smallest unit.
fn cds_picoseconds(time: &impl CdsBase) -> (u128, u128) {
    use cds::SubmillisPrecision::*;
    let unit = match time.submillis_precision() {
        Microseconds => 1_000_000,
        Picoseconds => 1,
        _ => PICOSECONDS_PER_MILLISECOND,
    };
    let of_day = u128::from(time.ms_of_day()) * PICOSECONDS_PER_MILLISECOND
        + u128::from(time.submillis()) * unit;
    let days = u128::from(time.ccsds_days_as_u32());
    (days * PICOSECONDS_PER_DAY + of_day, unit)
}

fn is_valid_cds_time(time: &impl CdsBase) -> bool {
    let (_, unit) = cds_picoseconds(time);
    time.ms_of_day() < MILLISECONDS_PER_DAY
        && u128::from(time.submillis()) * unit < PICOSECONDS_PER_MILLISECOND
}

fn check_cds_sum(
    before: &impl CdsBase,
    after: &impl CdsBase,
    days_until_wrap: u128,
    duration: Duration,
) {
    let (start, unit) = cds_picoseconds(before);
    let added = duration.as_nanos() * PICOSECONDS_PER_NANOSECOND / unit * unit;
    let expected = (start + added) % (days_until_wrap * PICOSECONDS_PER_DAY);
    let (after_picoseconds, _) = cds_picoseconds(after);
    assert_eq!(
        after_picoseconds, expected,
        "sum of a CDS time and {duration:?}"
    );
}

/// Fuzz target for the comparison, difference and sum of Unix times, and the sum of CDS and CUC
/// times with a duration.
pub fn time_math(data: &[u8]) {
    let mut data = FuzzInput::new(data);
    let kind = data.take_u8() % 4;
    // The seconds fit into 32 bits as a rule. A first byte of 0xff gives up to 40 bits, beyond the
    // 32 bits that some sums state as their limit.
    let secs = match data.take_u8() {
        0xff => u64::from_be_bytes(data.take_bytes()) >> 24,
        _ => u64::from(u32::from_be_bytes(data.take_bytes())),
    };
    let duration = Duration::new(
        secs,
        u32::from_be_bytes(data.take_bytes()) % NANOS_PER_SECOND,
    );
    // Each arm checks one time type against the same calculation in plain integers.
    match kind {
        0 => {
            // Two Unix times: their order, their difference and the sum with the duration.
            let (first, second) = (
                unix_time_from_input(&mut data),
                unix_time_from_input(&mut data),
            );
            assert_eq!(
                first.cmp(&second),
                total_nanos(first).cmp(&total_nanos(second))
            );
            let difference = (first - second).unwrap();
            let millis = difference.duration_absolute.as_millis() as i128
                * if difference.positive_duration { 1 } else { -1 };
            let rounding_error = total_nanos(first) - total_nanos(second) - millis * 1_000_000;
            assert!(
                rounding_error.abs() < 1_000_000,
                "a difference is off by 1 ms or more"
            );
            // Longer durations are stated to panic.
            if secs <= u64::from(u32::MAX) {
                let expected = total_nanos(first) + duration.as_nanos() as i128;
                assert_eq!(
                    total_nanos(first + duration),
                    expected,
                    "sum of {first:?} and {duration:?}"
                );
            }
        }
        1 => {
            // A CDS time with 16 bit days plus the duration. The days wrap around after 2^16.
            let bytes = data.take_bytes::<12>();
            if let Ok(time) = cds::CdsTime::from_bytes_with_u16_days(&bytes)
                && is_valid_cds_time(&time)
            {
                check_cds_sum(&time, &(time + duration), 1 << 16, duration);
                let mut sum_assigned = time;
                sum_assigned += duration;
                assert_eq!(sum_assigned, time + duration);
            }
        }
        2 => {
            // A CDS time with 24 bit days plus the duration. The days wrap around after 2^24.
            let bytes = data.take_bytes::<12>();
            if let Ok(time) = cds::CdsTime::from_bytes_with_u24_days(&bytes)
                && is_valid_cds_time(&time)
            {
                check_cds_sum(&time, &(time + duration), 1 << 24, duration);
            }
        }
        _ => {
            // A CUC time plus the duration, counted in units of its fraction. The counter wraps
            // around at its width.
            use spacepackets::time::TimeReader;
            let Ok(time) = cuc::CucTime::from_bytes(&data.take_bytes::<8>()) else {
                return;
            };
            let mut sum = time;
            sum += duration;
            let fraction_bits = 8 * time.fractions().resolution() as u32;
            let in_fraction_units = |time: &cuc::CucTime| {
                (u128::from(time.counter()) << fraction_bits)
                    + u128::from(time.fractions().counter())
            };
            let added = (duration.as_nanos() << fraction_bits) / u128::from(NANOS_PER_SECOND);
            let counter_bits = 8 * u32::from(time.counter_width());
            let expected =
                (in_fraction_units(&time) + added) % (1 << (fraction_bits + counter_bits));
            assert_eq!(
                in_fraction_units(&sum),
                expected,
                "sum of {time:?} and {duration:?}"
            );
            assert_eq!(
                (time + duration).counter_width(),
                time.counter_width(),
                "the sum has another width"
            );
        }
    }
}
