//! Reports from other mail servers about mail that says it's from one of
//! this server's domains (DMARC aggregate reports, RFC 7489 section 7.2).
//!
//! While a domain's mail comes here, its DMARC record asks for reports at
//! `dmarc-reports@` the domain ([`crate::domains::REPORTS`]). Large mail
//! services send one a day: from which addresses they had mail from the
//! domain, how many messages, and whether those passed the checks. Mail
//! from elsewhere that failed is someone pretending to be the domain, or a
//! service sending for it that isn't set up yet.
//!
//! A report is a zip or gzip file holding XML, which is read in the sandbox
//! ([`COMMAND`]). Only reports that pass the sender checks are kept, so
//! nobody can fill the page with made-up ones by pretending to be Google.

use std::borrow::Cow;
use std::io::{Cursor, Read};

use accordion_core::db::rusqlite::OptionalExtension;
use accordion_core::db::{Database, Migration};
use accordion_core::sql_now;
use mail_parser::MessageParser;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};

use crate::message::answer;
use crate::store::Error;

pub(crate) const MIGRATION: Migration = Migration {
    version: 14,
    name: "Keep reports about a domain's mail",
    sql: "
        -- Reports other servers sent about mail from a domain.
        CREATE TABLE mail_reports (
            id INTEGER PRIMARY KEY,
            domain TEXT NOT NULL REFERENCES mail_domains (name) ON DELETE CASCADE,
            -- The domain the report came from, which passed the checks, and
            -- what the report calls whoever made it.
            reporter TEXT NOT NULL,
            organization TEXT NOT NULL,
            -- Its ID there, so a report sent again counts once.
            report_id TEXT NOT NULL,
            -- The time it covers, in seconds since 1970.
            begins INTEGER NOT NULL,
            ends INTEGER NOT NULL,
            received_at TEXT NOT NULL,
            UNIQUE (domain, reporter, report_id)
        ) STRICT;
        CREATE INDEX mail_reports_ends ON mail_reports (domain, ends);

        -- What a report says about the mail from one address.
        CREATE TABLE mail_report_rows (
            report INTEGER NOT NULL REFERENCES mail_reports (id) ON DELETE CASCADE,
            -- The address the mail came from.
            source TEXT NOT NULL,
            messages INTEGER NOT NULL,
            -- Whether DKIM and SPF passed for the domain in From.
            dkim INTEGER NOT NULL CHECK (dkim IN (0, 1)),
            spf INTEGER NOT NULL CHECK (spf IN (0, 1))
        ) STRICT;
        CREATE INDEX mail_report_rows_report ON mail_report_rows (report);
    ",
};

/// The command the server runs in the sandbox to read the reports in the
/// message on standard input. It writes them as a JSON list.
pub const COMMAND: &str = "mail-report";

/// The most a report's XML can unpack to.
const MAX_XML: u64 = 32 * 1024 * 1024;

/// The most files looked at in one message, and rows taken from one report.
const MAX_FILES: usize = 4;
const MAX_ROWS: usize = 10_000;

/// What a report says.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Report {
    pub organization: String,
    pub report_id: String,
    /// The domain it's about.
    pub domain: String,
    pub begins: i64,
    pub ends: i64,
    pub rows: Vec<Row>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Row {
    pub source: String,
    pub messages: i64,
    pub dkim: bool,
    pub spf: bool,
}

/// Answers [`COMMAND`].
pub fn main() -> i32 {
    answer(|contents| {
        let reports = read(contents).ok_or("it isn't a message")?;
        serde_json::to_vec(&reports).map_err(|_| "couldn't write the reports")
    })
}

/// The reports in a message: its attachments, or the message itself when
/// it's only the XML.
fn read(contents: &[u8]) -> Option<Vec<Report>> {
    let message = MessageParser::default().parse(contents)?;
    let mut files: Vec<Cow<'_, [u8]>> = message
        .attachments()
        .take(MAX_FILES)
        .map(|part| part.decoded())
        .collect();
    if files.is_empty() {
        files.extend(
            message
                .parts()
                .filter(|part| {
                    part.content_type().is_some_and(|kind| {
                        let sub = kind.subtype().unwrap_or_default().to_ascii_lowercase();
                        ["xml", "zip", "gzip", "x-gzip"].contains(&sub.as_str())
                    })
                })
                .take(MAX_FILES)
                .map(|part| part.decoded()),
        );
    }
    let mut reports = Vec::new();
    for file in files {
        if let Some(report) = unpack(&file).as_deref().and_then(parse) {
            reports.push(report);
        }
    }
    Some(reports)
}

/// A report's XML, from a zip or gzip file, or as it is.
fn unpack(file: &[u8]) -> Option<Vec<u8>> {
    let mut xml = Vec::new();
    if file.starts_with(b"PK\x03\x04") {
        let mut zip = zip::ZipArchive::new(Cursor::new(file)).ok()?;
        let at = (0..zip.len()).find(|&at| {
            zip.name_for_index(at)
                .and_then(Result::ok)
                .is_some_and(|name| name.to_ascii_lowercase().ends_with(".xml"))
        })?;
        let entry = zip.by_index(at).ok()?;
        entry.take(MAX_XML + 1).read_to_end(&mut xml).ok()?;
    } else if file.starts_with(&[0x1f, 0x8b]) {
        flate2::read::GzDecoder::new(file)
            .take(MAX_XML + 1)
            .read_to_end(&mut xml)
            .ok()?;
    } else {
        xml = file.to_vec();
    }
    (xml.len() as u64 <= MAX_XML).then_some(xml)
}

/// Reads a report's XML. Element names count without their namespace, since
/// DMARC's next version adds one.
fn parse(xml: &[u8]) -> Option<Report> {
    let mut reader = quick_xml::Reader::from_reader(xml);
    reader.config_mut().expand_empty_elements = true;
    let mut path: Vec<String> = Vec::new();
    let mut report = Report::default();
    let mut row: Option<Row> = None;
    let mut buffer = Vec::new();
    loop {
        match reader.read_event_into(&mut buffer).ok()? {
            Event::Start(start) => {
                let name = start.local_name().as_ref().to_owned();
                if name == "record" {
                    row = Some(Row::default());
                }
                path.push(name);
                // Nothing in a report nests this deep.
                if path.len() > 16 {
                    return None;
                }
            }
            Event::End(_) => {
                if path.pop().as_deref() == Some("record")
                    && let Some(row) = row.take()
                    && !row.source.is_empty()
                    && report.rows.len() < MAX_ROWS
                {
                    report.rows.push(row);
                }
            }
            Event::Text(text) => {
                let text = text.xml10_content();
                let text = text.trim();
                let tail: Vec<&str> = path.iter().rev().take(2).map(String::as_str).collect();
                match (tail.first().copied(), tail.get(1).copied()) {
                    (Some("org_name"), Some("report_metadata")) => {
                        report.organization = text.to_owned();
                    }
                    (Some("report_id"), Some("report_metadata")) => {
                        report.report_id = text.to_owned();
                    }
                    (Some("begin"), Some("date_range")) => report.begins = text.parse().ok()?,
                    (Some("end"), Some("date_range")) => report.ends = text.parse().ok()?,
                    (Some("domain"), Some("policy_published")) => {
                        report.domain = text.to_ascii_lowercase();
                    }
                    (Some(field), Some(parent)) => {
                        if let Some(row) = &mut row {
                            match (field, parent) {
                                ("source_ip", "row") => row.source = text.to_owned(),
                                ("count", "row") => row.messages = text.parse().ok()?,
                                ("dkim", "policy_evaluated") => row.dkim = text == "pass",
                                ("spf", "policy_evaluated") => row.spf = text == "pass",
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buffer.clear();
    }
    let whole = !report.report_id.is_empty() && !report.domain.is_empty() && report.ends > 0;
    whole.then_some(report)
}

/// Keeps a report, unless it was kept before. Returns whether it's new.
pub(crate) async fn keep(db: &Database, reporter: &str, report: Report) -> Result<bool, Error> {
    let reporter = reporter.to_ascii_lowercase();
    db.write(move |tx| {
        let id: Option<i64> = tx
            .query_row(
                concat!(
                    "INSERT INTO mail_reports (domain, reporter, organization, report_id, begins,
                         ends, received_at)
                     SELECT name, ?2, ?3, ?4, ?5, ?6, ",
                    sql_now!(),
                    " FROM mail_domains WHERE name = ?1
                     ON CONFLICT DO NOTHING RETURNING id"
                ),
                (
                    &report.domain,
                    &reporter,
                    &report.organization,
                    &report.report_id,
                    report.begins,
                    report.ends,
                ),
                |row| row.get(0),
            )
            .optional()?;
        let Some(id) = id else { return Ok(false) };
        let mut insert = tx.prepare_cached(
            "INSERT INTO mail_report_rows (report, source, messages, dkim, spf)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for row in &report.rows {
            insert.execute((id, &row.source, row.messages.max(0), row.dkim, row.spf))?;
        }
        Ok(true)
    })
    .await
    .map_err(|err: accordion_core::db::Error| Error::from(err))
}

/// What reports said about a domain's mail lately, by where it came from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct Summary {
    pub reports: u64,
    /// Who sent them, such as `google.com`.
    pub reporters: Vec<String>,
    pub messages: u64,
    /// The messages that failed the checks.
    pub failed: u64,
    pub sources: Vec<Source>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Source {
    pub address: String,
    pub messages: u64,
    pub passed: u64,
    pub reporters: Vec<String>,
}

/// How many days of reports the summary covers.
pub(crate) const DAYS: i64 = 30;

/// The reports about `domain` from the last [`DAYS`].
pub(crate) async fn summary(db: &Database, domain: &str) -> Result<Summary, Error> {
    let domain = domain.to_owned();
    db.read(move |conn| {
        let since = format!("-{DAYS} days");
        let (reports, reporters): (i64, Option<String>) = conn.query_row(
            "SELECT count(*), group_concat(DISTINCT reporter) FROM mail_reports
             WHERE domain = ?1 AND ends >= unixepoch('now', ?2)",
            (&domain, &since),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let sources = conn
            .prepare_cached(
                "SELECT r.source, sum(r.messages),
                        sum(CASE WHEN r.dkim OR r.spf THEN r.messages ELSE 0 END),
                        group_concat(DISTINCT p.reporter)
                 FROM mail_report_rows r JOIN mail_reports p ON p.id = r.report
                 WHERE p.domain = ?1 AND p.ends >= unixepoch('now', ?2)
                 GROUP BY r.source
                 ORDER BY sum(r.messages) - sum(CASE WHEN r.dkim OR r.spf THEN r.messages
                                                     ELSE 0 END) DESC,
                          sum(r.messages) DESC, r.source
                 LIMIT 200",
            )?
            .query_map((&domain, &since), |row| {
                let reporters: String = row.get(3)?;
                Ok(Source {
                    address: row.get(0)?,
                    messages: row.get::<_, i64>(1)?.unsigned_abs(),
                    passed: row.get::<_, i64>(2)?.unsigned_abs(),
                    reporters: split(&reporters),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let messages = sources.iter().map(|source| source.messages).sum();
        let failed = sources
            .iter()
            .map(|source| source.messages - source.passed.min(source.messages))
            .sum();
        Ok(Summary {
            reports: reports.unsigned_abs(),
            reporters: split(reporters.as_deref().unwrap_or_default()),
            messages,
            failed,
            sources,
        })
    })
    .await
    .map_err(|err: accordion_core::db::Error| Error::from(err))
}

fn split(list: &str) -> Vec<String> {
    let mut names: Vec<String> = list
        .split(',')
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    const GOOGLE: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <report_id>4918734512874129</report_id>
    <date_range><begin>1765756800</begin><end>1765843199</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>example.com</domain><adkim>r</adkim><aspf>r</aspf><p>none</p><sp>none</sp><pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>198.51.100.20</source_ip>
      <count>12</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results><dkim><domain>example.com</domain><result>pass</result></dkim><spf><domain>example.com</domain><result>pass</result></spf></auth_results>
  </record>
  <record>
    <row>
      <source_ip>203.0.113.66</source_ip>
      <count>3</count>
      <policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results><spf><domain>spammer.example</domain><result>pass</result></spf></auth_results>
  </record>
</feedback>"#;

    #[test]
    fn reads_reports_as_large_services_send_them() {
        let report = parse(GOOGLE.as_bytes()).unwrap();
        assert_eq!(report.organization, "google.com");
        assert_eq!(report.report_id, "4918734512874129");
        assert_eq!(report.domain, "example.com");
        assert_eq!((report.begins, report.ends), (1_765_756_800, 1_765_843_199));
        assert_eq!(
            report.rows,
            [
                Row {
                    source: "198.51.100.20".into(),
                    messages: 12,
                    dkim: true,
                    spf: true
                },
                Row {
                    source: "203.0.113.66".into(),
                    messages: 3,
                    dkim: false,
                    spf: false
                },
            ]
        );
        // With DMARC's next version's namespace.
        let named = GOOGLE.replace(
            "<feedback>",
            r#"<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">"#,
        );
        assert_eq!(parse(named.as_bytes()), Some(report.clone()));
        // Half a report is none.
        assert_eq!(parse(&GOOGLE.as_bytes()[..300]), None);
        assert_eq!(parse(b"<html>hello</html>"), None);
    }

    #[test]
    fn unpacks_zip_and_gzip() {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(GOOGLE.as_bytes()).unwrap();
        let gzip = gzip.finish().unwrap();
        assert_eq!(unpack(&gzip).unwrap(), GOOGLE.as_bytes());

        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file("google.com!example.com!1765756800!1765843199.xml", options)
            .unwrap();
        zip.write_all(GOOGLE.as_bytes()).unwrap();
        let zip = zip.finish().unwrap().into_inner();
        assert_eq!(unpack(&zip).unwrap(), GOOGLE.as_bytes());

        // A small file that unpacks to too much isn't read.
        let mut bomb = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let zeros = vec![0_u8; 1024 * 1024];
        for _ in 0..=MAX_XML / zeros.len() as u64 {
            bomb.write_all(&zeros).unwrap();
        }
        let bomb = bomb.finish().unwrap();
        assert!(bomb.len() < 100 * 1024);
        assert_eq!(unpack(&bomb), None);
    }

    #[test]
    fn reads_the_attachment_of_a_message() {
        use base64ct::Encoding;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(GOOGLE.as_bytes()).unwrap();
        let file = base64ct::Base64::encode_string(&gzip.finish().unwrap());
        let message = format!(
            "From: noreply-dmarc-support@google.com\r\nTo: dmarc-reports@example.com\r\n\
             Subject: Report domain: example.com Submitter: google.com\r\n\
             MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nThis is an aggregate report.\r\n\
             --b\r\nContent-Type: application/gzip; name=\"report.xml.gz\"\r\n\
             Content-Disposition: attachment; filename=\"report.xml.gz\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{file}\r\n--b--\r\n"
        );
        let reports = read(message.as_bytes()).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].rows.len(), 2);
    }
}
