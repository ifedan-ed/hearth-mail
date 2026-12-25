/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use std::{
    path::PathBuf,
    time::{Duration, Instant, SystemTime},
};

use crate::config::telemetry::{LogTracer, RotationStrategy};

use mail_parser::DateTime;
use tokio::{
    fs::{File, OpenOptions},
    io::{AsyncWriteExt, BufWriter},
};
use trc::{
    Event, EventDetails, TelemetryEvent,
    ipc::subscriber::SubscriberBuilder,
    serializers::{json::JsonLogLine, text::FmtWriter},
};

// Hearth Mail (#456): a Log tracer writes text, as upstream, or one JSON object
// per line.
enum LogWriter {
    Text(FmtWriter<BufWriter<File>>),
    Json(BufWriter<File>, Vec<u8>),
}

impl LogWriter {
    fn new(writer: BufWriter<File>, settings: &LogTracer) -> Self {
        if settings.json {
            LogWriter::Json(writer, Vec::with_capacity(512))
        } else {
            LogWriter::Text(
                FmtWriter::new(writer)
                    .with_ansi(settings.ansi)
                    .with_multiline(settings.multiline),
            )
        }
    }

    async fn write(&mut self, event: &Event<EventDetails>) -> std::io::Result<()> {
        match self {
            LogWriter::Text(writer) => writer.write(event).await,
            LogWriter::Json(writer, line) => {
                line.clear();
                json_log_line(event, line)?;
                writer.write_all(line).await
            }
        }
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            LogWriter::Text(writer) => writer.flush().await,
            LogWriter::Json(writer, _) => writer.flush().await,
        }
    }
}

/// Hearth Mail (#456): an event as one line of JSON, newline included.
pub(crate) fn json_log_line(event: &Event<EventDetails>, out: &mut Vec<u8>) -> std::io::Result<()> {
    serde_json::to_writer(&mut *out, &JsonLogLine(event)).map_err(std::io::Error::other)?;
    out.push(b'\n');
    Ok(())
}

// Hearth Mail: when a Log tracer is started over on the same files (its rotation
// or format changed), the new one waits for the old one to write what it
// has queued, so their lines don't interleave. Keyed by path and prefix;
// each entry is the last tracer's "done" signal, sent when it ends.
type LogFileOwners = ahash::AHashMap<(String, String), tokio::sync::oneshot::Receiver<()>>;
static LOG_FILE_OWNERS: parking_lot::Mutex<Option<LogFileOwners>> = parking_lot::Mutex::new(None);

pub(crate) fn spawn_log_tracer(builder: SubscriberBuilder, settings: LogTracer) {
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let previous = LOG_FILE_OWNERS
        .lock()
        .get_or_insert_with(Default::default)
        .insert((settings.path.clone(), settings.prefix.clone()), done_rx);
    let (_, mut rx) = builder.register();
    tokio::spawn(async move {
        // Dropped when this tracer ends, however it ends
        let _done = done_tx;
        if let Some(previous) = previous {
            let _ = previous.await;
        }

        let mut log = LogFile::open(&settings).await;
        while let Some(events) = rx.recv().await {
            for event in events {
                log.write(&event).await;
            }
            log.flush().await;
        }
    });
}

/// Hearth Mail: how long a log that can't be written waits before its file is
/// opened again.
const RETRY_AFTER: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 10 });

/// Hearth Mail: the file a Log tracer writes to. A write that fails (a full disk,
/// say) closes it; it is opened again after a pause, so the log goes on once
/// there is room. It used to end there, until a restart.
struct LogFile<'x> {
    settings: &'x LogTracer,
    writer: Option<LogWriter>,
    rotates_at: u64,
    retry_at: Option<Instant>,
}

impl<'x> LogFile<'x> {
    async fn open(settings: &'x LogTracer) -> Self {
        let mut log = LogFile {
            settings,
            writer: None,
            rotates_at: 0,
            retry_at: None,
        };
        log.reopen().await;
        log
    }

    async fn reopen(&mut self) {
        match self.settings.build_writer().await {
            Some(writer) => {
                self.writer = Some(LogWriter::new(writer, self.settings));
                self.rotates_at = self.settings.next_rotation();
                self.retry_at = None;
            }
            None => self.close(),
        }
    }

    fn close(&mut self) {
        self.writer = None;
        self.retry_at = Some(Instant::now() + RETRY_AFTER);
    }

    async fn write(&mut self, event: &Event<EventDetails>) {
        // Check if we need to rotate the log file
        if self.writer.is_some() && self.rotates_at != 0 && event.inner.timestamp > self.rotates_at
        {
            self.flush().await;
            self.reopen().await;
        } else if self.writer.is_none()
            && self
                .retry_at
                .is_none_or(|retry_at| retry_at <= Instant::now())
        {
            self.reopen().await;
        }

        if let Some(writer) = &mut self.writer
            && let Err(err) = writer.write(event).await
        {
            trc::event!(
                Telemetry(TelemetryEvent::LogError),
                Reason = err.to_string(),
                Details = "Failed to write event to log"
            );
            self.close();
        }
    }

    async fn flush(&mut self) {
        if let Some(writer) = &mut self.writer
            && let Err(err) = writer.flush().await
        {
            trc::event!(
                Telemetry(TelemetryEvent::LogError),
                Reason = err.to_string(),
                Details = "Failed to flush log buffer"
            );
            self.close();
        }
    }
}

impl LogTracer {
    pub async fn build_writer(&self) -> Option<BufWriter<File>> {
        let now = DateTime::from_timestamp(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()) as i64,
        );
        let file_name = match self.rotate {
            RotationStrategy::Daily => {
                format!(
                    "{}.{:04}-{:02}-{:02}",
                    self.prefix, now.year, now.month, now.day
                )
            }
            RotationStrategy::Hourly => {
                format!(
                    "{}.{:04}-{:02}-{:02}T{:02}",
                    self.prefix, now.year, now.month, now.day, now.hour
                )
            }
            RotationStrategy::Minutely => {
                format!(
                    "{}.{:04}-{:02}-{:02}T{:02}:{:02}",
                    self.prefix, now.year, now.month, now.day, now.hour, now.minute
                )
            }
            RotationStrategy::Never => self.prefix.clone(),
        };
        let path = PathBuf::from(&self.path).join(file_name);

        match OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .await
        {
            Ok(writer) => Some(BufWriter::new(writer)),
            Err(err) => {
                trc::event!(
                    Telemetry(TelemetryEvent::LogError),
                    Details = "Failed to create log file",
                    Path = path.to_string_lossy().into_owned(),
                    Reason = err.to_string(),
                );
                None
            }
        }
    }

    pub fn next_rotation(&self) -> u64 {
        let mut now = DateTime::from_timestamp(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()) as i64,
        );

        now.second = 0;

        match self.rotate {
            RotationStrategy::Daily => {
                now.hour = 0;
                now.minute = 0;
                now.to_timestamp() as u64 + 86400
            }
            RotationStrategy::Hourly => {
                now.minute = 0;
                now.to_timestamp() as u64 + 3600
            }
            RotationStrategy::Minutely => now.to_timestamp() as u64 + 60,
            RotationStrategy::Never => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{LogFile, json_log_line};
    use crate::config::telemetry::{LogTracer, RotationStrategy};
    use trc::{Event, EventDetails, EventType, Key, Level, SmtpEvent, Value};

    // Hearth Mail (#456): a JSON line is one object with typed fields
    #[test]
    fn json_line_is_one_typed_object() {
        let event = Event {
            inner: EventDetails {
                typ: EventType::Smtp(SmtpEvent::ConnectionStart),
                timestamp: 1_794_996_000,
                level: Level::Info,
                span: None,
            },
            keys: vec![
                (Key::RemoteIp, Value::String("192.0.2.1".into())),
                (Key::RemotePort, Value::UInt(25)),
                (
                    Key::Details,
                    Value::String("a \"quoted\" word\nand a line".into()),
                ),
                (
                    Key::Contents,
                    Value::Array(vec![Value::Bool(true), Value::Int(-1)]),
                ),
            ],
        };
        let mut out = Vec::new();
        json_log_line(&event, &mut out).unwrap();

        let text = String::from_utf8(out).unwrap();
        assert!(text.ends_with('\n'));
        assert_eq!(text.matches('\n').count(), 1, "one line: {text}");
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["timestamp"], "2026-11-18T10:00:00Z");
        assert_eq!(json["level"], "info");
        assert_eq!(json["event"], "smtp.connection-start");
        assert!(json["description"].as_str().is_some_and(|d| !d.is_empty()));
        assert_eq!(json["data"]["remoteIp"], "192.0.2.1");
        assert_eq!(json["data"]["remotePort"], 25);
        assert_eq!(json["data"]["details"], "a \"quoted\" word\nand a line");
        assert_eq!(json["data"]["contents"], serde_json::json!([true, -1]));
    }
    // Hearth Mail: a log that can't be written goes on once it can
    #[tokio::test]
    async fn a_failed_log_is_opened_again() {
        let path = std::env::temp_dir().join(format!("hearth-mail-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let settings = LogTracer {
            path: path.to_string_lossy().into_owned(),
            prefix: "test.log".into(),
            rotate: RotationStrategy::Never,
            ansi: false,
            multiline: false,
            json: true,
        };
        let event = Event {
            inner: EventDetails {
                typ: EventType::Smtp(SmtpEvent::ConnectionStart),
                timestamp: 1_794_996_000,
                level: Level::Info,
                span: None,
            },
            keys: vec![],
        };

        // There is no such folder, then there is
        let mut log = LogFile::open(&settings).await;
        log.write(&event).await;
        std::fs::create_dir_all(&path).unwrap();
        log.write(&event).await;
        log.flush().await;
        let written = std::fs::read_to_string(path.join("test.log")).unwrap();
        assert_eq!(written.lines().count(), 1, "{written}");

        // A write that fails closes the file, the next event opens it again
        log.close();
        log.write(&event).await;
        log.flush().await;
        let written = std::fs::read_to_string(path.join("test.log")).unwrap();
        assert_eq!(written.lines().count(), 2, "{written}");
        let _ = std::fs::remove_dir_all(&path);
    }
}
