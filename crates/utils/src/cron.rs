/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified for Hearth Mail.
 */

use chrono::{DateTime, Datelike, Local, NaiveDate, TimeDelta, TimeZone, Timelike};
use std::{str::FromStr, time::Duration};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleCron {
    Day { hour: u32, minute: u32 },
    Week { day: u32, hour: u32, minute: u32 },
    Hour { minute: u32 },
}

impl SimpleCron {
    pub fn time_to_next(&self) -> Duration {
        let now = Local::now();
        self.next_after(&now)
            .and_then(|next| (next - now).to_std().ok())
            .unwrap_or_else(|| self.as_duration())
    }

    /// Hearth Mail: the first time after `now` this is due, by the wall clock.
    /// Weekdays count from Sunday (0) or Monday (1); 7 is Sunday too. A
    /// weekly job ran on the day the server was started, whatever its
    /// weekday, or up to a week late.
    fn next_after<Tz: TimeZone>(&self, now: &DateTime<Tz>) -> Option<DateTime<Tz>> {
        let at = |date: NaiveDate, hour: u32, minute: u32| {
            let at = |hour| {
                now.timezone()
                    .with_ymd_and_hms(date.year(), date.month(), date.day(), hour, minute, 0)
                    .earliest()
            };
            // An hour the clocks skip in spring is the one after it
            at(hour).or_else(|| at(hour + 1))
        };
        let (weekday, hour, minute) = match self {
            SimpleCron::Day { hour, minute } => (None, *hour, *minute),
            SimpleCron::Week { day, hour, minute } => (Some(*day % 7), *hour, *minute),
            SimpleCron::Hour { minute } => {
                let hour = now.clone() - TimeDelta::try_minutes(now.minute().into())?;
                return (0..=2)
                    .map(|ahead| {
                        hour.clone() + TimeDelta::minutes(ahead * 60 + i64::from(*minute))
                            - TimeDelta::seconds(now.second().into())
                            - TimeDelta::nanoseconds(now.nanosecond().into())
                    })
                    .find(|next| next > now);
            }
        };
        now.date_naive()
            .iter_days()
            .take(9)
            .filter(|date| {
                weekday.is_none_or(|weekday| date.weekday().num_days_from_sunday() == weekday)
            })
            .filter_map(|date| at(date, hour, minute))
            .find(|next| next > now)
    }

    pub fn as_duration(&self) -> Duration {
        match self {
            SimpleCron::Day { .. } => Duration::from_secs(24 * 60 * 60),
            SimpleCron::Week { .. } => Duration::from_secs(7 * 24 * 60 * 60),
            SimpleCron::Hour { .. } => Duration::from_secs(60 * 60),
        }
    }
}

impl FromStr for SimpleCron {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut hour = 0;
        let mut minute = 0;

        for (pos, value) in value.split(' ').enumerate() {
            if pos == 0 {
                minute = value
                    .parse::<u32>()
                    .map_err(|_| "Invalid cron key: failed to parse cron minute".to_string())?;
                if !(0..=59).contains(&minute) {
                    return Err(format!(
                        "Invalid cron key: failed to parse minute, invalid value: {minute}"
                    ));
                }
            } else if pos == 1 {
                if value
                    .as_bytes()
                    .first()
                    .ok_or_else(|| "Invalid cron key: failed to parse cron hour".to_string())?
                    == &b'*'
                {
                    return Ok(SimpleCron::Hour { minute });
                } else {
                    hour = value
                        .parse::<u32>()
                        .map_err(|_| "Invalid cron key: failed to parse cron hour".to_string())?;
                    if !(0..=23).contains(&hour) {
                        return Err(format!(
                            "Invalid cron key: failed to parse hour, invalid value: {hour}"
                        ));
                    }
                }
            } else if pos == 2 {
                if value
                    .as_bytes()
                    .first()
                    .ok_or_else(|| "Invalid cron key: failed to parse cron weekday".to_string())?
                    == &b'*'
                {
                    return Ok(SimpleCron::Day { hour, minute });
                } else {
                    let day = value.parse::<u32>().map_err(|_| {
                        "Invalid cron key: failed to parse cron weekday".to_string()
                    })?;
                    if !(1..=7).contains(&day) {
                        return Err(format!(
                            "Invalid cron key: failed to parse weekday, invalid value: {}, range is 1 (Monday) to 7 (Sunday).",
                            day,
                        ));
                    }

                    return Ok(SimpleCron::Week { day, hour, minute });
                }
            }
        }

        Err("Invalid cron key: parse cron expression.".to_string())
    }
}

impl Default for SimpleCron {
    fn default() -> Self {
        SimpleCron::Hour { minute: 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::SimpleCron;
    use chrono::{DateTime, Datelike, TimeDelta, TimeZone, Timelike, Utc};

    #[test]
    fn a_weekly_job_runs_on_its_day() {
        // 2026-01-04 is a Sunday
        let sunday = Utc.with_ymd_and_hms(2026, 1, 4, 0, 0, 0).unwrap();
        for today in 0..7 {
            for hour in [1, 3, 5] {
                let now = sunday + TimeDelta::days(today) + TimeDelta::hours(hour);
                for day in 0..=7 {
                    let next = SimpleCron::Week {
                        day,
                        hour: 3,
                        minute: 0,
                    }
                    .next_after(&now)
                    .unwrap();
                    assert_eq!(
                        next.weekday().num_days_from_sunday(),
                        day % 7,
                        "{now} {day}"
                    );
                    assert_eq!((next.hour(), next.minute()), (3, 0));
                    assert!(
                        next > now && next - now <= TimeDelta::days(7),
                        "{now} {next}"
                    );
                }
            }
        }
    }

    #[test]
    fn daily_and_hourly_jobs_run_at_the_next_time() {
        let at = |text: &str| text.parse::<DateTime<Utc>>().unwrap();
        for (cron, now, next) in [
            (
                SimpleCron::Day { hour: 3, minute: 5 },
                "2026-02-28T03:04:59Z",
                "2026-02-28T03:05:00Z",
            ),
            (
                SimpleCron::Day { hour: 3, minute: 5 },
                "2026-02-28T03:05:00Z",
                "2026-03-01T03:05:00Z",
            ),
            (
                SimpleCron::Hour { minute: 10 },
                "2026-02-28T03:09:30Z",
                "2026-02-28T03:10:00Z",
            ),
            (
                SimpleCron::Hour { minute: 10 },
                "2026-02-28T23:10:00Z",
                "2026-03-01T00:10:00Z",
            ),
        ] {
            assert_eq!(cron.next_after(&at(now)), Some(at(next)), "{cron:?} {now}");
        }
    }
}
