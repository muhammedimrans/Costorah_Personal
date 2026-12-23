//! Exporting the activity log, from the dashboard's Download button (`GET /v1/audit/export`) or the terminal
//! (`aineb-agent log --export FILE`). Nothing leaves the laptop: the file goes where the person saves it.
//!
//! Two formats:
//! - JSON Lines, the record that can be checked: one header line, then every line of `audit.jsonl` exactly as it
//!   is on disk, then every signed checkpoint as `{"checkpoint":{...}}`. `aineb-agent audit verify FILE` checks it
//!   on the laptop that wrote it (the text of each record is checked against a key that never leaves the laptop).
//! - CSV, for reading in a spreadsheet: one row per record, the text in plain words. Cells that a spreadsheet would
//!   run as a formula (starting with = + - @, a tab or a carriage return) get a leading apostrophe.

use crate::auditstore::{CpLine, Line};
use aineb_core::audit::{record_hash, Log, SignedCheckpoint};
use aineb_core::canary::hex;
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Jsonl,
    Csv,
}

impl Format {
    pub fn parse(s: &str) -> Option<Format> {
        match s.to_ascii_lowercase().as_str() {
            "jsonl" | "json" | "ndjson" => Some(Format::Jsonl),
            "csv" => Some(Format::Csv),
            _ => None,
        }
    }
    /// From a file name: `.csv` is CSV, anything else the signed JSON Lines.
    pub fn from_path(p: &str) -> Format {
        if p.to_ascii_lowercase().ends_with(".csv") {
            Format::Csv
        } else {
            Format::Jsonl
        }
    }
    pub fn ext(self) -> &'static str {
        match self {
            Format::Jsonl => "jsonl",
            Format::Csv => "csv",
        }
    }
    pub fn content_type(self) -> &'static str {
        match self {
            Format::Jsonl => "application/x-ndjson; charset=utf-8",
            Format::Csv => "text/csv; charset=utf-8",
        }
    }
}

/// The complete lines of `audit.jsonl`, each as written and parsed. A last line without its newline is a write
/// still in progress (the service appends while the file is read) and is left out.
pub fn complete_lines(text: &str) -> Result<Vec<(&str, Line)>, String> {
    let body = match text.rfind('\n') {
        Some(i) => &text[..=i],
        None => "",
    };
    let mut out = vec![];
    for (i, raw) in body.lines().enumerate() {
        let raw = raw.trim_end_matches('\r');
        if raw.trim().is_empty() {
            continue;
        }
        let l: Line = serde_json::from_str(raw).map_err(|e| format!("audit line {}: {e}", i + 1))?;
        out.push((raw, l));
    }
    Ok(out)
}

fn complete_checkpoints(text: &str) -> Result<Vec<CpLine>, String> {
    let body = match text.rfind('\n') {
        Some(i) => &text[..=i],
        None => "",
    };
    body.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l.trim_end_matches('\r')).map_err(|e| format!("checkpoint: {e}"))).collect()
}

/// The signed JSON Lines export of `audit.jsonl` and `checkpoints.jsonl` (their text). Checkpoints that cover more
/// records than the export holds (written after the records were read) are left out.
/// The header's `seal` is keyed with this laptop's secret (`log`) and says where the file ends.
pub fn jsonl(audit: &str, checkpoints: &str, device_key: &str, now: u64, log: &Log) -> Result<(String, usize), String> {
    let lines = complete_lines(audit)?;
    let cps: Vec<CpLine> = complete_checkpoints(checkpoints)?.into_iter().filter(|c| c.size as usize <= lines.len()).collect();
    let header = json!({
        "costorah_activity_export": 1,
        "exported_at": iso_utc(now),
        "records": lines.len(),
        "checkpoints": cps.len(),
        "device_key": device_key,
        "seal": seal(log, lines.len(), &iso_utc(now), lines.last().map(|(_, l)| l))?,
        "check": "aineb-agent audit verify FILE, on the laptop that wrote it",
    });
    let mut out = String::with_capacity(audit.len() + checkpoints.len() + 512);
    out.push_str(&header.to_string());
    out.push('\n');
    for (raw, _) in &lines {
        out.push_str(raw);
        out.push('\n');
    }
    for c in &cps {
        out.push_str(&json!({ "checkpoint": c }).to_string());
        out.push('\n');
    }
    Ok((out, lines.len()))
}

/// The number of records, the time of the export and the last record, keyed with this laptop's secret: cutting records
/// (and the checkpoints that cover them) off the end of the file no longer goes unnoticed.
pub fn seal(log: &Log, records: usize, exported_at: &str, last: Option<&Line>) -> Result<String, String> {
    let last = match last {
        Some(l) => hex(&record_hash(&l.record().ok_or_else(|| format!("record {}: malformed", l.seq))?)),
        None => String::new(),
    };
    Ok(hex(&log.keyed("export", format!("{records} {exported_at} {last}").as_bytes())))
}

/// What a JSON Lines export holds: (header, records, checkpoints).
pub fn parse_bundle(text: &str) -> Result<(Value, Vec<Line>, Vec<SignedCheckpoint>), String> {
    let mut header = Value::Null;
    let mut lines = vec![];
    let mut cps = vec![];
    for (i, raw) in text.lines().enumerate() {
        let raw = raw.trim_end_matches('\r');
        if raw.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(raw).map_err(|e| format!("line {}: not JSON ({e})", i + 1))?;
        if v.get("costorah_activity_export").is_some() {
            if i != 0 {
                return Err(format!("line {}: the export header must be the first line", i + 1));
            }
            header = v;
        } else if let Some(c) = v.get("checkpoint") {
            let c: CpLine = serde_json::from_value(c.clone()).map_err(|e| format!("line {}: bad checkpoint ({e})", i + 1))?;
            cps.push(c.signed().ok_or_else(|| format!("line {}: bad checkpoint", i + 1))?);
        } else {
            if !cps.is_empty() {
                return Err(format!("line {}: a record after the checkpoints", i + 1));
            }
            lines.push(serde_json::from_value(v).map_err(|e| format!("line {}: not an activity record ({e})", i + 1))?);
        }
    }
    if header.is_null() {
        return Err("this is not a Costorah activity export (no header line); for the log itself run `aineb-agent audit verify`".into());
    }
    Ok((header, lines, cps))
}

/// The CSV export of `audit.jsonl` (its text): a byte-order mark (so spreadsheets read it as UTF-8), a header row
/// and one row per record, lines ending in CRLF (RFC 4180).
pub fn csv(audit: &str) -> Result<(String, usize), String> {
    let lines = complete_lines(audit)?;
    let mut out = String::with_capacity(audit.len() + 256);
    out.push('\u{feff}');
    out.push_str("seq,time_utc,session,what,decision,result,detail\r\n");
    for (_, l) in &lines {
        let result = match crate::service::decision_kind(&l.decision) {
            "deny" => "blocked",
            "ask" => "asked",
            _ => "allowed",
        };
        let row = [l.seq.to_string(), iso_utc(l.ts), l.actor.clone(), l.action.clone(), l.decision.clone(), result.to_string(), crate::service::plain_detail(&l.action, &l.detail)];
        out.push_str(&row.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    Ok((out, lines.len()))
}

/// One CSV cell: always quoted, quotes doubled, and a leading apostrophe on text a spreadsheet would run as a
/// formula (OWASP's list: = + - @ tab carriage return).
pub fn csv_cell(s: &str) -> String {
    let guarded = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_string() };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

/// "costorah-activity-20261221-192842.csv"
pub fn filename(f: Format, now: u64) -> String {
    let t = iso_utc(now);
    let stamp: String = t.chars().filter(|c| c.is_ascii_digit() || *c == 'T').collect::<String>().replace('T', "-");
    format!("costorah-activity-{stamp}.{}", f.ext())
}

/// Unix seconds as "2026-12-21T19:28:42Z".
pub fn iso_utc(ts: u64) -> String {
    let days = (ts / 86400) as i64;
    let secs = ts % 86400;
    // days since 1970-01-01 to a civil date (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso_utc(1_797_881_322), "2026-12-21T19:28:42Z");
        assert_eq!(filename(Format::Csv, 1_797_881_322), "costorah-activity-20261221-192842.csv");
    }

    #[test]
    fn csv_cells_cannot_become_formulas() {
        for bad in ["=HYPERLINK(\"http://x\",\"y\")", "+1+1", "-2+3", "@SUM(A1)", "\t=1", "\r=1"] {
            let c = csv_cell(bad);
            assert!(c.starts_with("\"'"), "{bad:?} -> {c}");
        }
        assert_eq!(csv_cell("rm -rf ~"), "\"rm -rf ~\"");
        assert_eq!(csv_cell("say \"hi\", then go"), "\"say \"\"hi\"\", then go\"");
        assert_eq!(csv_cell("two\nlines"), "\"two\nlines\"");
    }

    #[test]
    fn formats() {
        assert_eq!(Format::from_path("a.CSV"), Format::Csv);
        assert_eq!(Format::from_path("a.jsonl"), Format::Jsonl);
        assert_eq!(Format::from_path("log"), Format::Jsonl);
        assert_eq!(Format::parse("csv"), Some(Format::Csv));
        assert_eq!(Format::parse("xml"), None);
    }

    #[test]
    fn a_half_written_last_line_is_left_out() {
        let l = r#"{"seq":1,"ts":5,"actor":"a","action":"b","decision":"allow","detail":"d","detail_mac":"00","prev":"00"}"#;
        let text = format!("{l}\n{{\"seq\":2,\"ts\"");
        let got = complete_lines(&text).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, l);
        assert!(complete_lines("").unwrap().is_empty());
        assert!(complete_lines("not json\n").is_err());
    }

    #[test]
    fn bundles_need_a_header_and_records_before_checkpoints() {
        assert!(parse_bundle("").is_err());
        let l = r#"{"seq":1,"ts":5,"actor":"a","action":"b","decision":"allow","detail":"d","detail_mac":"00","prev":"00"}"#;
        assert!(parse_bundle(&format!("{l}\n")).unwrap_err().contains("not a Costorah activity export"));
        let cp = format!(r#"{{"checkpoint":{{"size":1,"head":"{}","sig":"{}"}}}}"#, "00".repeat(32), "00".repeat(64));
        let h = r#"{"costorah_activity_export":1}"#;
        assert!(parse_bundle(&format!("{h}\n{cp}\n{l}\n")).unwrap_err().contains("after the checkpoints"));
        let (_, recs, cps) = parse_bundle(&format!("{h}\n{l}\n{cp}\n")).unwrap();
        assert_eq!((recs.len(), cps.len()), (1, 1));
    }
}
