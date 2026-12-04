//! Reads log lines from a file or standard input into the store.
//!
//! A file reader follows rotation (MON-R8):
//! - rename: the path gets a new inode. The reader first reads the old file
//!   to its end, then starts the new file at offset 0.
//! - copy and truncate: the file gets shorter than the reader position. The
//!   reader starts again at offset 0.
//!
//! Limits: the reader knows one path. When a file is rotated two times before
//! the reader opens it, the reader never sees that file. Copy and truncate
//! loses the lines that the reader did not read before the truncate.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pqtk_profiles::Profiles;

use crate::event::Event;
use crate::privacy::ClientAddr;
use crate::store::{Batch, Position, Store};
use crate::time;

/// The input format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// The spec 01 JSON access log line.
    Pqtk,
    /// Zeek `ssl.log`, JSON or TSV.
    Zeek,
}

/// Write to the store after this many lines, or after `FLUSH_INTERVAL`.
const FLUSH_LINES: u64 = 20_000;
const FLUSH_INTERVAL: Duration = Duration::from_millis(500);
const POLL: Duration = Duration::from_millis(100);
/// A line longer than this is malformed. It protects the memory of the process.
const MAX_LINE: usize = 64 * 1024;

/// Called for each event, for the live metrics.
pub type Observer = Arc<Mutex<dyn FnMut(&Event) + Send>>;

/// The reader state for one input.
pub struct Ingest<'a> {
    pub profiles: &'a Profiles,
    pub store: &'a mut Store,
    pub mode: &'a ClientAddr,
    pub format: Format,
    pub observer: Option<Observer>,
    zeek: crate::zeek::Parser,
    batch: Batch,
    last_flush: Instant,
    /// Totals for this run.
    pub parsed: u64,
    pub malformed: u64,
}

impl<'a> Ingest<'a> {
    pub fn new(
        profiles: &'a Profiles,
        store: &'a mut Store,
        mode: &'a ClientAddr,
        format: Format,
    ) -> Self {
        Ingest {
            profiles,
            store,
            mode,
            format,
            observer: None,
            zeek: crate::zeek::Parser::default(),
            batch: Batch::default(),
            last_flush: Instant::now(),
            parsed: 0,
            malformed: 0,
        }
    }

    fn line(&mut self, line: &str) {
        let line = line.trim_end_matches(['\n', '\r']);
        if line.trim().is_empty() {
            return;
        }
        let event = if line.len() > MAX_LINE {
            None
        } else {
            match self.format {
                Format::Pqtk => crate::event::parse_line(self.profiles, line),
                Format::Zeek => match self.zeek.parse(self.profiles, line) {
                    crate::zeek::Parsed::Event(event) => Some(*event),
                    crate::zeek::Parsed::Skip => return,
                    crate::zeek::Parsed::Malformed => None,
                },
            }
        };
        match event {
            Some(event) => {
                if let Some(observer) = &self.observer
                    && let Ok(mut call) = observer.lock()
                {
                    call(&event);
                }
                self.batch.add(event, self.mode, time::now());
                self.parsed += 1;
            }
            None => {
                self.batch.malformed += 1;
                self.malformed += 1;
            }
        }
    }

    fn flush(&mut self, position: Option<(&str, Position)>) -> Result<(), String> {
        self.last_flush = Instant::now();
        if self.batch.is_empty() && position.is_none() {
            return Ok(());
        }
        self.store.commit(&mut self.batch, position)
    }

    /// Reads standard input, or another stream, to its end.
    pub fn stream(&mut self, input: impl Read) -> Result<(), String> {
        let mut reader = BufReader::new(input);
        let mut buffer = Vec::new();
        loop {
            buffer.clear();
            let read = reader
                .read_until(b'\n', &mut buffer)
                .map_err(|e| format!("cannot read the input: {e}"))?;
            if read == 0 {
                break;
            }
            self.line(&String::from_utf8_lossy(&buffer));
            if self.batch.parsed + self.batch.malformed >= FLUSH_LINES {
                self.flush(None)?;
            }
        }
        self.flush(None)
    }

    /// Reads a log file. With `follow`, waits for more lines and follows
    /// rotation until `stop` is set. Without it, stops at the end of the file.
    pub fn file(&mut self, path: &Path, follow: bool, stop: &AtomicBool) -> Result<(), String> {
        let key = path.to_string_lossy().into_owned();
        let open = |path: &Path| {
            File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))
        };
        let mut file = loop {
            match open(path) {
                Ok(file) => break file,
                // A follower can start before the proxy makes the file.
                Err(_) if follow && !stop.load(Ordering::Relaxed) => std::thread::sleep(POLL),
                Err(error) => return Err(error),
            }
        };
        let metadata = |file: &File| {
            file.metadata()
                .map_err(|e| format!("cannot read {}: {e}", path.display()))
        };
        let mut inode = metadata(&file)?.ino();
        let mut offset = match self.store.position(&key)? {
            Some(saved) if saved.inode == inode && saved.offset <= metadata(&file)?.len() => {
                saved.offset
            }
            _ => 0,
        };
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(file);
        let mut partial: Vec<u8> = Vec::new();
        let mut rotation_seen = false;
        loop {
            let read = reader
                .read_until(b'\n', &mut partial)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            if read > 0 && partial.ends_with(b"\n") {
                offset += partial.len() as u64;
                let text = String::from_utf8_lossy(&partial).into_owned();
                self.line(&text);
                partial.clear();
                if self.batch.parsed + self.batch.malformed >= FLUSH_LINES
                    || self.last_flush.elapsed() >= FLUSH_INTERVAL
                {
                    self.flush(Some((&key, Position { inode, offset })))?;
                }
                continue;
            }
            if read > 0 && partial.len() > MAX_LINE {
                // A line with no end. Count it once and drop its bytes.
                offset += partial.len() as u64;
                partial.clear();
                self.batch.malformed += 1;
                self.malformed += 1;
                continue;
            }
            // The end of the file, perhaps in the middle of a line.
            self.flush(Some((&key, Position { inode, offset })))?;
            if !follow {
                if !partial.is_empty() {
                    // The last line has no newline. It is complete: the file is at its end.
                    let text = String::from_utf8_lossy(&partial).into_owned();
                    offset += partial.len() as u64;
                    self.line(&text);
                    partial.clear();
                    self.flush(Some((&key, Position { inode, offset })))?;
                }
                return Ok(());
            }
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            match std::fs::metadata(path) {
                Ok(current) if current.ino() != inode => {
                    // Rotation by rename. The writer can have added lines to
                    // the old file after the last read: read once more, and
                    // change to the new file only after a read that gave nothing.
                    if !rotation_seen {
                        rotation_seen = true;
                        continue;
                    }
                    if read > 0 {
                        continue;
                    }
                    if let Ok(next) = open(path) {
                        rotation_seen = false;
                        inode = metadata(&next)?.ino();
                        offset = 0;
                        partial.clear();
                        reader = BufReader::new(next);
                        continue;
                    }
                }
                Ok(current) if current.len() < offset => {
                    // Rotation by copy and truncate.
                    offset = 0;
                    partial.clear();
                    reader.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                    continue;
                }
                _ => {}
            }
            std::thread::sleep(POLL);
        }
    }
}
