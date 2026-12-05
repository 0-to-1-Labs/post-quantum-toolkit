//! The reports: shares per class, readiness verdict, and exposure per service.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;

use crate::event::{self, NOT_AVAILABLE, UNKNOWN};
use crate::store::Store;
use crate::time::{self, DAY};

/// What a classical connection lacks (MON-R19). The text has no condition and
/// names no future event.
pub const CLASSICAL_NOTE: &str = "a classical connection is not protected: it has no protection against an attack on classical key exchange";

/// The limit line of every exposure report (MON-R18).
pub const EXPOSURE_LIMIT: &str =
    "Traffic before the data start is unknown. For that period, treat every service as exposed.";

/// The settings of the readiness verdict (MON-R6).
#[derive(Clone, Copy, Debug)]
pub struct Verdict {
    /// The limit for the classical share and for the unknown share, in percent.
    pub threshold_percent: f64,
    /// The number of days that must stay under the limit.
    pub window_days: i64,
}

impl Default for Verdict {
    fn default() -> Self {
        Verdict {
            threshold_percent: 0.1,
            window_days: 14,
        }
    }
}

#[derive(Debug, Serialize, PartialEq)]
pub struct ClassShare {
    pub class: String,
    pub count: i64,
    pub percent: f64,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct GroupCount {
    pub group: String,
    pub class: String,
    pub count: i64,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct ClientCount {
    pub client: String,
    pub service: String,
    pub count: i64,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct DayRow {
    pub day: String,
    pub total: i64,
    pub hybrid: i64,
    pub pq: i64,
    pub classical: i64,
    pub unknown: i64,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Readiness {
    pub ready: bool,
    pub threshold_percent: f64,
    pub window_days: i64,
    pub reason: String,
}

/// The `report` output (MON-R5, MON-R13, MON-R16).
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema: u32,
    pub since: String,
    pub until: String,
    pub data_start: Option<String>,
    pub total: i64,
    pub classes: Vec<ClassShare>,
    pub groups: Vec<GroupCount>,
    pub unknown_reasons: BTreeMap<String, i64>,
    pub unknown_group_names: BTreeMap<String, i64>,
    /// `None`: the input has no certificate signature field ("not available").
    pub certificate_signatures: Option<Vec<ClassShare>>,
    pub top_classical_clients: Vec<ClientCount>,
    pub daily: Vec<DayRow>,
    pub readiness: Readiness,
    pub lines_malformed: i64,
}

fn percent(count: i64, total: i64) -> f64 {
    if total == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        let value = count as f64 * 100.0 / total as f64;
        (value * 1000.0).round() / 1000.0
    }
}

fn shares(counts: &BTreeMap<String, i64>, order: &[&str]) -> Vec<ClassShare> {
    let total: i64 = counts.values().sum();
    order
        .iter()
        .map(|class| {
            let count = counts.get(*class).copied().unwrap_or(0);
            ClassShare {
                class: (*class).to_string(),
                count,
                percent: percent(count, total),
            }
        })
        .collect()
}

/// Makes the report for the days from `since` to `now` (seconds, UTC).
pub fn report(
    store: &Store,
    since: i64,
    now: i64,
    verdict: Verdict,
    top: usize,
) -> Result<Report, String> {
    let (first_day, last_day) = (since.div_euclid(DAY), now.div_euclid(DAY));
    let range: [&dyn rusqlite::ToSql; 2] = [&first_day, &last_day];

    let mut classes: BTreeMap<String, i64> = BTreeMap::new();
    for (class, count) in store.rows(
        "SELECT class, sum(count) FROM handshakes WHERE day BETWEEN ?1 AND ?2 GROUP BY class",
        &range,
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
    )? {
        classes.insert(class, count);
    }
    let total: i64 = classes.values().sum();

    let groups = store.rows(
        "SELECT grp, class, sum(count) FROM handshakes WHERE day BETWEEN ?1 AND ?2
         GROUP BY grp, class ORDER BY sum(count) DESC, grp",
        &range,
        |r| {
            Ok(GroupCount {
                group: r.get(0)?,
                class: r.get(1)?,
                count: r.get(2)?,
            })
        },
    )?;

    let unknown_reasons = store
        .rows(
            "SELECT reason, sum(count) FROM handshakes
             WHERE day BETWEEN ?1 AND ?2 AND class = 'unknown' GROUP BY reason",
            &range,
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )?
        .into_iter()
        .collect();
    let unknown_group_names = store
        .rows("SELECT name, count FROM unknown_groups", &[], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?
        .into_iter()
        .collect();

    let mut certs: BTreeMap<String, i64> = BTreeMap::new();
    for (class, count) in store.rows(
        "SELECT cert_class, sum(count) FROM handshakes WHERE day BETWEEN ?1 AND ?2 GROUP BY cert_class",
        &range,
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
    )? {
        certs.insert(class, count);
    }
    // MON-R16: "not available" when no line had the field; never a zero.
    let with_field: i64 = certs
        .iter()
        .filter(|(c, _)| c.as_str() != NOT_AVAILABLE)
        .map(|(_, n)| n)
        .sum();
    let certificate_signatures =
        (with_field > 0).then(|| shares(&certs, &["pq", "classical", UNKNOWN, NOT_AVAILABLE]));

    let limit = i64::try_from(top).unwrap_or(10);
    let top_classical_clients = store.rows(
        "SELECT client, service, sum(count) FROM clients
         WHERE day BETWEEN ?1 AND ?2 AND class = 'classical'
         GROUP BY client, service ORDER BY sum(count) DESC, client LIMIT ?3",
        &[&first_day, &last_day, &limit],
        |r| {
            Ok(ClientCount {
                client: r.get(0)?,
                service: r.get(1)?,
                count: r.get(2)?,
            })
        },
    )?;

    let mut days: BTreeMap<i64, DayRow> = BTreeMap::new();
    for (day, class, count) in store.rows(
        "SELECT day, class, sum(count) FROM handshakes WHERE day BETWEEN ?1 AND ?2 GROUP BY day, class",
        &range,
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)),
    )? {
        let row = days.entry(day).or_insert_with(|| DayRow {
            day: time::format_day(day),
            total: 0,
            hybrid: 0,
            pq: 0,
            classical: 0,
            unknown: 0,
        });
        row.total += count;
        match class.as_str() {
            "hybrid" => row.hybrid += count,
            "pq" => row.pq += count,
            "classical" => row.classical += count,
            _ => row.unknown += count,
        }
    }

    let data_start = store.meta("data_start")?;
    let readiness = readiness(store, data_start, now, verdict)?;
    Ok(Report {
        schema: 1,
        since: time::format_day(first_day),
        until: time::format_day(last_day),
        data_start: data_start.map(time::format_timestamp),
        total,
        classes: shares(&classes, &["hybrid", "pq", "classical", UNKNOWN]),
        groups,
        unknown_reasons,
        unknown_group_names,
        certificate_signatures,
        top_classical_clients,
        daily: days.into_values().collect(),
        readiness,
        lines_malformed: store.meta("lines_malformed")?.unwrap_or(0),
    })
}

/// The readiness verdict. The window is the last `window_days` days that end
/// with the day of `now`. It does not depend on `--since`.
fn readiness(
    store: &Store,
    data_start: Option<i64>,
    now: i64,
    verdict: Verdict,
) -> Result<Readiness, String> {
    let last_day = now.div_euclid(DAY);
    let first_day = last_day - verdict.window_days + 1;
    let make = |ready: bool, reason: String| Readiness {
        ready,
        threshold_percent: verdict.threshold_percent,
        window_days: verdict.window_days,
        reason,
    };
    let Some(start) = data_start else {
        return Ok(make(false, "not ready: the store has no data".to_string()));
    };
    if start.div_euclid(DAY) > first_day {
        let have = last_day - start.div_euclid(DAY) + 1;
        return Ok(make(
            false,
            format!(
                "not ready: the data covers {have} of the {} days of the window (data start {})",
                verdict.window_days,
                time::format_day(start.div_euclid(DAY))
            ),
        ));
    }
    let rows = store.rows(
        "SELECT day, sum(count),
                sum(CASE WHEN class = 'classical' THEN count ELSE 0 END),
                sum(CASE WHEN class = 'unknown' THEN count ELSE 0 END)
         FROM handshakes WHERE day BETWEEN ?1 AND ?2 GROUP BY day ORDER BY day",
        &[&first_day, &last_day],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        },
    )?;
    if rows.is_empty() {
        return Ok(make(
            false,
            "not ready: no connection in the window".to_string(),
        ));
    }
    for (day, total, classical, unknown) in rows {
        for (name, count) in [("classical", classical), ("unknown", unknown)] {
            let share = percent(count, total);
            // Compare the exact share. The rounded value is for the message only.
            #[allow(clippy::cast_precision_loss)]
            let exact = count as f64 * 100.0 / total as f64;
            if exact >= verdict.threshold_percent {
                return Ok(make(
                    false,
                    format!(
                        "not ready: on {} the {name} share was {share}% ({count} of {total}); the limit is under {}%",
                        time::format_day(day),
                        verdict.threshold_percent
                    ),
                ));
            }
        }
    }
    Ok(make(
        true,
        format!(
            "ready for pq-required: on each of the last {} days the classical share and the unknown share were under {}%",
            verdict.window_days, verdict.threshold_percent
        ),
    ))
}

/// One service in the exposure report (MON-R18).
#[derive(Debug, Serialize, PartialEq)]
pub struct ServiceExposure {
    pub service: String,
    pub first_classical: String,
    pub last_classical: String,
    pub classical_count: i64,
    pub total_count: i64,
    pub classical_percent: f64,
    pub weakest_cipher: String,
}

#[derive(Debug, Serialize)]
pub struct Exposure {
    pub schema: u32,
    pub since: String,
    pub data_start: Option<String>,
    pub limit: &'static str,
    pub services: Vec<ServiceExposure>,
    pub services_with_no_classical_handshake: Vec<String>,
}

/// Makes the exposure report: each service that had a classical handshake.
pub fn exposure(store: &Store, since: i64) -> Result<Exposure, String> {
    let first_day = since.div_euclid(DAY);
    let totals: BTreeMap<String, (i64, i64)> = store
        .rows(
            "SELECT service, sum(count), sum(CASE WHEN class = 'classical' THEN count ELSE 0 END)
             FROM handshakes WHERE day >= ?1 GROUP BY service",
            &[&first_day],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    (r.get::<_, i64>(1)?, r.get::<_, i64>(2)?),
                ))
            },
        )?
        .into_iter()
        .collect();
    let times: BTreeMap<String, (i64, i64)> = store
        .rows(
            "SELECT service, first_ts, last_ts FROM classical_times",
            &[],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    (r.get::<_, i64>(1)?, r.get::<_, i64>(2)?),
                ))
            },
        )?
        .into_iter()
        .collect();
    let ciphers = store.rows(
        "SELECT service, cipher, tls_version FROM handshakes
         WHERE day >= ?1 AND class = 'classical' GROUP BY service, cipher, tls_version",
        &[&first_day],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        },
    )?;
    let mut weakest: BTreeMap<String, (u32, String)> = BTreeMap::new();
    for (service, cipher, version) in ciphers {
        let rank = event::cipher_rank(&cipher, &version);
        let label = format!("{cipher} (TLS {version})");
        match weakest.get(&service) {
            Some((best, name)) if (*best, name.as_str()) <= (rank, label.as_str()) => {}
            _ => {
                weakest.insert(service, (rank, label));
            }
        }
    }
    let mut services = Vec::new();
    let mut clean = Vec::new();
    for (service, (total, classical)) in totals {
        if classical == 0 {
            clean.push(service);
            continue;
        }
        // The first and last time are over all data; cut the first to the range.
        let (first, last) = times.get(&service).copied().unwrap_or((since, since));
        services.push(ServiceExposure {
            first_classical: time::format_timestamp(first.max(first_day * DAY)),
            last_classical: time::format_timestamp(last),
            classical_count: classical,
            total_count: total,
            classical_percent: percent(classical, total),
            weakest_cipher: weakest
                .get(&service)
                .map_or_else(|| UNKNOWN.to_string(), |w| w.1.clone()),
            service,
        });
    }
    services.sort_by(|a, b| {
        b.classical_count
            .cmp(&a.classical_count)
            .then(a.service.cmp(&b.service))
    });
    Ok(Exposure {
        schema: 1,
        since: time::format_day(first_day),
        data_start: store.meta("data_start")?.map(time::format_timestamp),
        limit: EXPOSURE_LIMIT,
        services,
        services_with_no_classical_handshake: clean,
    })
}

// -- Text and CSV forms --------------------------------------------------------

fn csv_field(text: &str) -> String {
    // A leading =, +, -, or @ can run as a formula in a spreadsheet.
    let guarded = if text.starts_with(['=', '+', '-', '@']) {
        format!("'{text}")
    } else {
        text.to_string()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

impl Report {
    pub fn table(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "TLS handshakes from {} to {} (UTC)",
            self.since, self.until
        );
        let _ = writeln!(
            out,
            "data start: {}",
            self.data_start.as_deref().unwrap_or("no data")
        );
        let _ = writeln!(out, "total: {}", self.total);
        for share in &self.classes {
            let _ = writeln!(
                out,
                "  {:<10} {:>10}  {:>7.3}%",
                share.class, share.count, share.percent
            );
        }
        for (reason, count) in &self.unknown_reasons {
            let _ = writeln!(out, "  unknown, reason {reason}: {count}");
        }
        for (name, count) in &self.unknown_group_names {
            let _ = writeln!(out, "  unknown group name {name}: {count}");
        }
        let _ = writeln!(out, "groups:");
        for group in &self.groups {
            let _ = writeln!(
                out,
                "  {:<22} {:<10} {:>10}",
                group.group, group.class, group.count
            );
        }
        match &self.certificate_signatures {
            None => {
                let _ = writeln!(
                    out,
                    "certificate signatures: not available (the input has no tls_cert_sig field)"
                );
            }
            Some(shares) => {
                let _ = writeln!(out, "certificate signatures:");
                for share in shares.iter().filter(|s| s.count > 0) {
                    let _ = writeln!(
                        out,
                        "  {:<14} {:>10}  {:>7.3}%",
                        share.class, share.count, share.percent
                    );
                }
            }
        }
        let _ = writeln!(out, "note: {CLASSICAL_NOTE}");
        let _ = writeln!(out, "top classical clients:");
        if self.top_classical_clients.is_empty() {
            let _ = writeln!(out, "  none");
        }
        for client in &self.top_classical_clients {
            let _ = writeln!(
                out,
                "  {:<24} {:<20} {:>10}",
                client.client, client.service, client.count
            );
        }
        let _ = writeln!(out, "daily:");
        let _ = writeln!(
            out,
            "  day         total     hybrid         pq  classical    unknown"
        );
        for day in &self.daily {
            let _ = writeln!(
                out,
                "  {} {:>10} {:>10} {:>10} {:>10} {:>10}",
                day.day, day.total, day.hybrid, day.pq, day.classical, day.unknown
            );
        }
        if self.lines_malformed > 0 {
            let _ = writeln!(
                out,
                "malformed lines since the store began: {}",
                self.lines_malformed
            );
        }
        let _ = writeln!(out, "verdict: {}", self.readiness.reason);
        out
    }

    /// One row per day, for audit evidence.
    pub fn csv(&self) -> String {
        let mut out = String::from("day,total,hybrid,pq,classical,unknown,classical_percent\n");
        for day in &self.daily {
            let _ = writeln!(
                out,
                "{},{},{},{},{},{},{}",
                day.day,
                day.total,
                day.hybrid,
                day.pq,
                day.classical,
                day.unknown,
                percent(day.classical, day.total)
            );
        }
        out
    }
}

impl Exposure {
    pub fn table(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Services with a classical TLS handshake since {} (UTC)",
            self.since
        );
        let _ = writeln!(
            out,
            "data start: {}",
            self.data_start.as_deref().unwrap_or("no data")
        );
        let _ = writeln!(out, "limit: {}", self.limit);
        let _ = writeln!(out, "note: {CLASSICAL_NOTE}");
        if self.services.is_empty() {
            let _ = writeln!(out, "no service had a classical handshake in this range");
        }
        for s in &self.services {
            let _ = writeln!(out, "service: {}", s.service);
            let _ = writeln!(out, "  first classical handshake: {}", s.first_classical);
            let _ = writeln!(out, "  last classical handshake:  {}", s.last_classical);
            let _ = writeln!(
                out,
                "  classical: {} of {} ({}%)",
                s.classical_count, s.total_count, s.classical_percent
            );
            let _ = writeln!(out, "  weakest cipher: {}", s.weakest_cipher);
        }
        if !self.services_with_no_classical_handshake.is_empty() {
            let _ = writeln!(
                out,
                "services with no classical handshake in this range: {}",
                self.services_with_no_classical_handshake.join(", ")
            );
        }
        out
    }

    pub fn csv(&self) -> String {
        let mut out = format!(
            "# data_start,{}\n# limit,{}\n",
            self.data_start.as_deref().unwrap_or("no data"),
            csv_field(self.limit)
        );
        out.push_str("service,first_classical,last_classical,classical_count,total_count,classical_percent,weakest_cipher\n");
        for s in &self.services {
            let _ = writeln!(
                out,
                "{},{},{},{},{},{},{}",
                csv_field(&s.service),
                s.first_classical,
                s.last_classical,
                s.classical_count,
                s.total_count,
                s.classical_percent,
                csv_field(&s.weakest_cipher)
            );
        }
        out
    }
}
