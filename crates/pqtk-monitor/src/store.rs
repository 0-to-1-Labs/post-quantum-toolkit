//! The SQLite store: daily roll-ups, never a raw line (MON-R8).

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::event::Event;
use crate::privacy::ClientAddr;
use crate::time::DAY;

/// The most raw names of unknown groups that the store keeps.
pub const MAX_UNKNOWN_NAMES: i64 = 50;

const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS handshakes (
    day INTEGER NOT NULL, service TEXT NOT NULL, class TEXT NOT NULL, grp TEXT NOT NULL,
    tls_version TEXT NOT NULL, reason TEXT NOT NULL, cipher TEXT NOT NULL,
    cert_class TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (day, service, class, grp, tls_version, reason, cipher, cert_class)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS clients (
    day INTEGER NOT NULL, service TEXT NOT NULL, client TEXT NOT NULL, class TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (day, service, client, class)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS classical_times (
    service TEXT PRIMARY KEY, first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS unknown_groups (
    name TEXT PRIMARY KEY, count INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY, inode INTEGER NOT NULL, offset INTEGER NOT NULL
) WITHOUT ROWID;
";

type HandshakeKey = (
    i64,
    String,
    &'static str,
    String,
    String,
    &'static str,
    String,
    &'static str,
);

/// Counts in memory, between two writes to the store.
#[derive(Default)]
pub struct Batch {
    handshakes: HashMap<HandshakeKey, i64>,
    clients: HashMap<(i64, String, String, &'static str), i64>,
    classical: HashMap<String, (i64, i64)>,
    unknown: HashMap<String, i64>,
    first_time: Option<i64>,
    /// Lines that gave an event.
    pub parsed: u64,
    /// Lines that the parser refused.
    pub malformed: u64,
}

impl Batch {
    /// Adds one connection. `now` is the time for a line with no time of its own.
    pub fn add(&mut self, event: Event, mode: &ClientAddr, now: i64) {
        let time = event.time.unwrap_or(now);
        let day = time.div_euclid(DAY);
        self.first_time = Some(self.first_time.map_or(time, |t| t.min(time)));
        self.parsed += 1;
        if event.class == "classical" || event.class == crate::event::UNKNOWN {
            let client = mode.apply(&event.client_addr);
            *self
                .clients
                .entry((day, event.service.clone(), client, event.class))
                .or_default() += 1;
        }
        if event.class == "classical" {
            let entry = self
                .classical
                .entry(event.service.clone())
                .or_insert((time, time));
            entry.0 = entry.0.min(time);
            entry.1 = entry.1.max(time);
        }
        if let Some(name) = event.raw_group {
            *self.unknown.entry(name).or_default() += 1;
        }
        *self
            .handshakes
            .entry((
                day,
                event.service,
                event.class,
                event.group,
                event.tls_version,
                event.reason,
                event.cipher,
                event.cert_class,
            ))
            .or_default() += 1;
    }

    /// True when the batch holds nothing to write.
    pub fn is_empty(&self) -> bool {
        self.handshakes.is_empty() && self.malformed == 0
    }
}

/// The position of the reader in one log file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    pub inode: u64,
    pub offset: u64,
}

/// The store.
pub struct Store {
    conn: Connection,
}

fn text_error(error: rusqlite::Error) -> String {
    format!("store error: {error}")
}

impl Store {
    /// Opens or creates the store file.
    pub fn open(path: &Path) -> Result<Self, String> {
        let conn = Connection::open(path)
            .map_err(|e| format!("cannot open the store {}: {e}", path.display()))?;
        // A report can read the store while `run` writes it.
        conn.busy_timeout(BUSY_TIMEOUT).map_err(text_error)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(text_error)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(text_error)?;
        Self::init(conn)
    }

    /// Opens a store file for a report. It changes nothing in the file.
    pub fn open_read_only(path: &Path) -> Result<Self, String> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("cannot open the store {}: {e}", path.display()))?;
        conn.busy_timeout(BUSY_TIMEOUT).map_err(text_error)?;
        Ok(Store { conn })
    }

    /// A store in memory, for the one-shot batch mode and for tests.
    pub fn in_memory() -> Result<Self, String> {
        Self::init(Connection::open_in_memory().map_err(text_error)?)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(SCHEMA).map_err(text_error)?;
        Ok(Store { conn })
    }

    /// Writes a batch and the reader position in one transaction: after a
    /// crash, the counts and the position still agree.
    pub fn commit(
        &mut self,
        batch: &mut Batch,
        position: Option<(&str, Position)>,
    ) -> Result<(), String> {
        let tx = self.conn.transaction().map_err(text_error)?;
        {
            let mut handshake = tx
                .prepare_cached(
                    "INSERT INTO handshakes VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
                     ON CONFLICT DO UPDATE SET count = count + excluded.count",
                )
                .map_err(text_error)?;
            for ((day, service, class, group, version, reason, cipher, cert), count) in
                batch.handshakes.drain()
            {
                handshake
                    .execute(params![
                        day, service, class, group, version, reason, cipher, cert, count
                    ])
                    .map_err(text_error)?;
            }
            let mut client = tx
                .prepare_cached(
                    "INSERT INTO clients VALUES (?1,?2,?3,?4,?5)
                     ON CONFLICT DO UPDATE SET count = count + excluded.count",
                )
                .map_err(text_error)?;
            for ((day, service, name, class), count) in batch.clients.drain() {
                client
                    .execute(params![day, service, name, class, count])
                    .map_err(text_error)?;
            }
            let mut times = tx
                .prepare_cached(
                    "INSERT INTO classical_times VALUES (?1,?2,?3)
                     ON CONFLICT DO UPDATE SET first_ts = min(first_ts, excluded.first_ts),
                                               last_ts = max(last_ts, excluded.last_ts)",
                )
                .map_err(text_error)?;
            for (service, (first, last)) in batch.classical.drain() {
                times
                    .execute(params![service, first, last])
                    .map_err(text_error)?;
            }
            for (name, count) in batch.unknown.drain() {
                let known: i64 = tx
                    .query_row("SELECT count(*) FROM unknown_groups", [], |r| r.get(0))
                    .map_err(text_error)?;
                let name = if known >= MAX_UNKNOWN_NAMES
                    && tx
                        .query_row(
                            "SELECT 1 FROM unknown_groups WHERE name = ?1",
                            [&name],
                            |_| Ok(()),
                        )
                        .optional()
                        .map_err(text_error)?
                        .is_none()
                {
                    "(other names)".to_string()
                } else {
                    name
                };
                tx.execute(
                    "INSERT INTO unknown_groups VALUES (?1,?2)
                     ON CONFLICT DO UPDATE SET count = count + excluded.count",
                    params![name, count],
                )
                .map_err(text_error)?;
            }
            for (key, amount) in [
                ("lines_parsed", batch.parsed),
                ("lines_malformed", batch.malformed),
            ] {
                tx.execute(
                    "INSERT INTO meta VALUES (?1, ?2)
                     ON CONFLICT DO UPDATE SET value = CAST(value AS INTEGER) + ?2",
                    params![key, i64::try_from(amount).unwrap_or(i64::MAX)],
                )
                .map_err(text_error)?;
            }
            if let Some(first) = batch.first_time.take() {
                tx.execute(
                    "INSERT INTO meta VALUES ('data_start', ?1)
                     ON CONFLICT DO UPDATE SET value = min(CAST(value AS INTEGER), ?1)",
                    [first],
                )
                .map_err(text_error)?;
            }
            if let Some((path, position)) = position {
                tx.execute(
                    "INSERT INTO files VALUES (?1,?2,?3)
                     ON CONFLICT DO UPDATE SET inode = excluded.inode, offset = excluded.offset",
                    params![
                        path,
                        position.inode.cast_signed(),
                        position.offset.cast_signed()
                    ],
                )
                .map_err(text_error)?;
            }
        }
        tx.commit().map_err(text_error)?;
        batch.parsed = 0;
        batch.malformed = 0;
        Ok(())
    }

    /// The saved position of the reader in one file.
    pub fn position(&self, path: &str) -> Result<Option<Position>, String> {
        self.conn
            .query_row(
                "SELECT inode, offset FROM files WHERE path = ?1",
                [path],
                |r| {
                    Ok(Position {
                        inode: r.get::<_, i64>(0)?.cast_unsigned(),
                        offset: r.get::<_, i64>(1)?.cast_unsigned(),
                    })
                },
            )
            .optional()
            .map_err(text_error)
    }

    /// One number from the `meta` table.
    pub fn meta(&self, key: &str) -> Result<Option<i64>, String> {
        self.conn
            .query_row(
                "SELECT CAST(value AS INTEGER) FROM meta WHERE key = ?1",
                [key],
                |r| r.get(0),
            )
            .optional()
            .map_err(text_error)
    }

    /// Runs a query and collects its rows.
    pub fn rows<T>(
        &self,
        sql: &str,
        args: &[&dyn rusqlite::ToSql],
        map: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, String> {
        let mut statement = self.conn.prepare(sql).map_err(text_error)?;
        let rows = statement.query_map(args, map).map_err(text_error)?;
        rows.collect::<Result<Vec<T>, _>>().map_err(text_error)
    }
}
