//! Tests for `model`.

use super::*;
use crate::error::Error;

pub(crate) const INVOICE: &str = "Message-ID: <inv-1@shop.example>\r\n\
Date: Wed, 11 Nov 2026 10:00:00 +0100\r\n\
From: Shop Ltd <billing@shop.example>\r\n\
To: Example Ltd <alice@example.com>, info@example.com\r\n\
Cc: Accounting <accounting@example.com>\r\n\
Subject: Invoice 4711\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\
\r\n\
--b\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Invoice attached.\r\n\
--b\r\n\
Content-Type: application/pdf; name=\"invoice.pdf\"\r\n\
Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBERi0=\r\n\
--b\r\n\
Content-Type: application/x-unknown\r\n\
Content-Disposition: attachment\r\n\
\r\n\
x\r\n\
--b--\r\n";

#[test]
fn summarizes_headers_with_flags() -> Result<(), Error> {
    let raw = RawHeader {
        uid: Uid::new(7)?,
        flags: vec!["\\SEEN".into(), "\\Flagged".into(), "$Forwarded".into()],
        size: 1234,
        header: INVOICE.as_bytes().to_vec(),
    };
    let s = summary_from_header(&raw);
    assert_eq!(s.message_id, Some(MessageId::parse("inv-1@shop.example")?));
    assert_eq!(
        s.mail_ref,
        MailRef::from_message_id(&MessageId::parse("inv-1@shop.example")?)
    );
    assert_eq!(s.from, "Shop Ltd <billing@shop.example>");
    assert_eq!(s.subject, "Invoice 4711");
    assert_eq!(s.date.as_deref(), Some("2026-11-11T10:00:00+01:00"));
    assert!(s.flags.seen && s.flags.flagged && s.flags.forwarded && s.likely_attachments);
    Ok(())
}

#[test]
fn falls_back_without_message_id() -> Result<(), Error> {
    let raw = RawHeader {
        uid: Uid::new(1)?,
        flags: vec![],
        size: 5,
        header: b"From: a@b.de\r\nContent-Type: text/plain\r\n\r\n".to_vec(),
    };
    let s = summary_from_header(&raw);
    assert!(s.message_id.is_none() && s.date.is_none() && !s.flags.seen && !s.likely_attachments);
    assert_eq!(s.from, "a@b.de");
    assert_eq!(s.mail_ref, MailRef::from_fallback("", "a@b.de", "", 5));
    let empty = RawHeader {
        header: Vec::new(),
        ..raw
    };
    assert_eq!(summary_from_header(&empty).from, "");
    Ok(())
}

#[test]
fn details_include_text_recipients_and_attachments() -> Result<(), Error> {
    let raw = RawMessage {
        uid: Uid::new(7)?,
        flags: vec![],
        size: 4711,
        body: INVOICE.as_bytes().to_vec(),
    };
    let d = detail_from_message(&raw, 5);
    assert_eq!(d.text, "Invoi");
    assert!(d.text_truncated);
    assert_eq!(
        d.to,
        vec!["Example Ltd <alice@example.com>", "info@example.com"]
    );
    assert_eq!(d.cc, vec!["Accounting <accounting@example.com>"]);
    assert_eq!(d.attachments.len(), 2);
    let pdf = d
        .attachments
        .first()
        .ok_or_else(|| Error::InvalidInput("missing".into()))?;
    assert_eq!(pdf.name.as_deref(), Some("invoice.pdf"));
    assert_eq!(pdf.mime, "application/pdf");
    let full = detail_from_message(&raw, 1000);
    assert!(!full.text_truncated);
    let empty = detail_from_message(
        &RawMessage {
            body: Vec::new(),
            ..raw
        },
        10,
    );
    assert!(empty.text.is_empty() && empty.attachments.is_empty() && empty.to.is_empty());
    Ok(())
}

#[test]
fn mime_fallbacks() -> Result<(), Error> {
    let body = b"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\n\
Content-Type: text/plain\r\n\r\nHi\r\n--b\r\n\
Content-Type: application\r\nContent-Disposition: attachment; filename=\"a.bin\"\r\n\r\nx\r\n--b\r\n\
Content-Disposition: attachment; filename=\"b.bin\"\r\n\r\ny\r\n--b--\r\n";
    let raw = RawMessage {
        uid: Uid::new(1)?,
        flags: vec![],
        size: 300,
        body: body.to_vec(),
    };
    let d = detail_from_message(&raw, 10);
    let mimes: Vec<&str> = d.attachments.iter().map(|a| a.mime.as_str()).collect();
    assert!(
        mimes.iter().all(|m| *m == OCTET_STREAM || m.contains('/')),
        "{mimes:?}"
    );
    assert!(mimes.contains(&OCTET_STREAM));
    assert_eq!(mime_of(None), OCTET_STREAM);
    Ok(())
}

#[test]
fn address_variants() {
    let msg = MessageParser::default().parse_headers(b"To: \"Only Name\" <>, plain@x.de\r\n\r\n");
    let list = addresses(msg.as_ref().and_then(mail_parser::Message::to));
    assert!(list.contains(&"plain@x.de".to_owned()));
}

#[test]
fn show_and_list_agree_on_the_reference() -> Result<(), Error> {
    // Without a Message-ID the reference hashes the size; the server's
    // RFC822.SIZE may differ from the bytes received (line endings).
    let mail = b"From: a@example.com\r\nSubject: no id\r\n\r\nbody\r\n".to_vec();
    let size = 999;
    let listed = summary_from_header(&RawHeader {
        uid: Uid::new(3)?,
        flags: vec![],
        size,
        header: mail.clone(),
    });
    let shown = detail_from_message(
        &RawMessage {
            uid: Uid::new(3)?,
            flags: vec![],
            size,
            body: mail,
        },
        10,
    );
    assert_eq!(shown.summary.mail_ref, listed.mail_ref);
    assert_eq!(shown.summary.size, 999);
    Ok(())
}

fn attachment(index: usize, name: Option<&str>, mime: &str) -> AttachmentData {
    AttachmentData {
        index,
        name: name.map(str::to_owned),
        mime: mime.to_owned(),
        content: Ok(Vec::new()),
    }
}

#[test]
fn attachments_come_with_their_content_in_show_order() -> Result<(), Error> {
    let raw = RawMessage {
        uid: Uid::new(7)?,
        flags: vec![],
        size: 4711,
        body: INVOICE.as_bytes().to_vec(),
    };
    let found = attachments_of(&raw);
    let listed = detail_from_message(&raw, 0).attachments;
    assert_eq!(found.len(), listed.len());
    for (data, info) in found.iter().zip(&listed) {
        assert_eq!((&data.name, &data.mime), (&info.name, &info.mime));
    }
    let contents: Vec<_> = found.iter().map(|a| a.content.clone()).collect();
    assert_eq!(contents, [Ok(b"%PDF-".to_vec()), Ok(b"x".to_vec())]);
    assert_eq!(found.iter().map(|a| a.index).collect::<Vec<_>>(), [1, 2]);
    assert!(
        attachments_of(&RawMessage {
            body: Vec::new(),
            ..raw
        })
        .is_empty()
    );
    Ok(())
}

#[test]
fn file_names_stay_inside_the_directory() {
    let cases = [
        (
            Some("RE 22083 Wagner.pdf"),
            "application/pdf",
            "RE 22083 Wagner.pdf",
        ),
        (Some("../../etc/passwd"), "text/plain", "passwd"),
        (
            Some("C:\\Users\\x\\evil.exe"),
            "application/octet-stream",
            "evil.exe",
        ),
        (Some("..."), "application/pdf", "attachment-3.pdf"),
        (Some(".hidden"), "text/plain", "hidden"),
        (
            Some("a:b*c?\"<>|\u{7}.txt"),
            "text/plain",
            "a_b_c______.txt",
        ),
        (Some("  name. "), "text/plain", "name"),
        (Some("dir/"), "image/png", "attachment-3.png"),
        (None, "image/jpeg", "attachment-3.jpg"),
        (None, "image/gif", "attachment-3.gif"),
        (None, "text/plain", "attachment-3.txt"),
        (None, "text/html", "attachment-3.html"),
        (None, "text/calendar", "attachment-3.ics"),
        (None, "message/rfc822", "attachment-3.eml"),
        (None, "application/xml", "attachment-3.xml"),
        (None, "text/xml", "attachment-3.xml"),
        (None, "application/zip", "attachment-3.zip"),
        (None, "application/x-unknown", "attachment-3.bin"),
    ];
    for (name, mime, expected) in cases {
        assert_eq!(file_name(&attachment(3, name, mime)), expected, "{name:?}");
    }
}

#[test]
fn long_file_names_fit_in_bytes_and_keep_their_extension() {
    // 84 three-byte characters: 88 characters, but 256 bytes with `.pdf`.
    let wide = format!("{}.pdf", "\u{20ac}".repeat(84));
    let name = file_name(&attachment(1, Some(&wide), "application/pdf"));
    assert!(name.len() <= MAX_FILE_NAME_BYTES, "{}", name.len());
    assert!(name.ends_with("\u{20ac}.pdf"));
    for attempt in [2, 10, 1000] {
        let numbered = numbered_name(&name, attempt);
        assert!(
            numbered.len() <= MAX_FILE_NAME_BYTES,
            "{attempt}: {}",
            numbered.len()
        );
        assert!(numbered.ends_with(&format!("\u{20ac} ({attempt}).pdf")));
    }
    // A name that just fits loses characters only once a number is added.
    let fits = format!("{}.pdf", "\u{20ac}".repeat(65));
    assert_eq!(file_name(&attachment(1, Some(&fits), "")), fits);
    assert!(numbered_name(&fits, 2).len() <= MAX_FILE_NAME_BYTES);
    // An overlong "extension" is part of the stem and is cut with it.
    let odd = format!("{}.{}", "y".repeat(200), "z".repeat(20));
    let cut = file_name(&attachment(1, Some(&odd), "application/pdf"));
    assert_eq!(cut.len(), MAX_FILE_NAME_BYTES);
    assert!(cut.chars().all(|c| c == 'y'));
    // Dots and spaces at the cut are dropped.
    let dotted = format!("{}. .pdf", "w".repeat(198));
    assert_eq!(
        file_name(&attachment(1, Some(&dotted), "")),
        format!("{}.pdf", "w".repeat(196))
    );
}

#[test]
fn taken_names_are_numbered() {
    assert_eq!(numbered_name("invoice.pdf", 1), "invoice.pdf");
    assert_eq!(numbered_name("invoice.pdf", 2), "invoice (2).pdf");
    assert_eq!(numbered_name("README", 3), "README (3)");
    assert_eq!(numbered_name(".pdf", 2), ".pdf (2)");
}

/// A mail with one attachment per transfer encoding, and one broken.
pub(crate) const ENCODINGS: &str = "Message-ID: <enc@x>\r\n\
Subject: Encodings\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\
\r\n\
--b\r\n\
Content-Type: text/plain\r\n\
\r\n\
See attachments.\r\n\
--b\r\n\
Content-Type: text/xml; charset=ISO-8859-1\r\n\
Content-Disposition: attachment; filename=\"invoice.xml\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iSVNPLTg4NTktMSI/Pgo8bmFt\r\n\
ZT5N/GxsZXI8L25hbWU+Cg==\r\n\
--b\r\n\
Content-Type: text/plain; charset=ISO-8859-1\r\n\
Content-Disposition: attachment; filename=\"note.txt\"\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\
\r\n\
M=FCller, sehr lange Zeile, die umbrochen=\r\n\
\x20wird\r\n\
--b\r\n\
Content-Type: application/pdf\r\n\
Content-Disposition: attachment; filename=\"broken.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBE!i0=\r\n\
--b\r\n\
Content-Type: application/pdf\r\n\
Content-Disposition: attachment; filename=\"cut.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBER\r\n\
--b\r\n\
Content-Type: text/plain\r\n\
Content-Disposition: attachment; filename=\"cut.txt\"\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\
\r\n\
EUR=2\r\n\
--b--\r\n";

#[test]
fn attachments_keep_their_bytes_and_report_broken_encodings() -> Result<(), Error> {
    let raw = RawMessage {
        uid: Uid::new(8)?,
        flags: vec![],
        size: 1,
        body: ENCODINGS.as_bytes().to_vec(),
    };
    let found = attachments_of(&raw);
    let contents: Vec<_> = found.iter().map(|a| a.content.clone()).collect();
    assert_eq!(
        contents,
        [
            // Latin-1 stays Latin-1: 0xFC, not the UTF-8 pair 0xC3 0xBC.
            Ok(
                b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<name>M\xfcller</name>\n"
                    .to_vec()
            ),
            Ok(b"M\xfcller, sehr lange Zeile, die umbrochen wird".to_vec()),
            Err("its transfer encoding is broken"),
            Err("its base64 is invalid or incomplete"),
            Err("its quoted-printable is invalid or incomplete"),
        ]
    );
    Ok(())
}

#[test]
fn base64_must_be_complete() {
    assert_eq!(decode_base64(b"JVBERi0="), Ok(b"%PDF-".to_vec()));
    assert_eq!(decode_base64(b"JVBE\r\nRi0"), Ok(b"%PDF-".to_vec()));
    assert!(decode_base64(b"JVBER").is_err());
    assert!(decode_base64(b"JVBERi1=").is_err());
}

#[test]
fn quoted_printable_escapes_must_be_complete() {
    for (body, decoded) in [
        (&b"M=FCller"[..], &b"M\xfcller"[..]),
        (b"soft=\r\nbreak", b"softbreak"),
        (b"soft= \t\r\nbreak", b"softbreak"),
        (b"ends with a soft break=", b"ends with a soft break"),
    ] {
        assert_eq!(
            decode_quoted_printable(body).as_deref(),
            Ok(decoded),
            "{body:?}"
        );
    }
    for body in [&b"EUR=2"[..], b"EUR=2 ", b"=G1"] {
        assert!(decode_quoted_printable(body).is_err(), "{body:?}");
    }
}
