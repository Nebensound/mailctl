//! Output types and parsing of raw mail data into them.

use base64::Engine as _;
use base64::engine::GeneralPurpose;
use base64::engine::general_purpose::PAD_INDIFFERENT;
use mail_parser::decoders::quoted_printable::quoted_printable_decode;
use mail_parser::{Address, Encoding, MessageParser, MessagePart, MimeHeaders};
use serde::Serialize;

use crate::store::{FLAG_FLAGGED, FLAG_FORWARDED, FLAG_SEEN, RawHeader, RawMessage, has_flag};
use crate::types::{MailRef, MessageId, Uid};

/// One mail in a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MailSummary {
    /// Stable short reference (hash of the `Message-ID`).
    pub mail_ref: MailRef,
    /// UID in the listed folder.
    pub uid: Uid,
    /// `Message-ID` without angle brackets, if present.
    pub message_id: Option<MessageId>,
    /// `Date` header in RFC 3339, if parseable.
    pub date: Option<String>,
    /// Sender as `Name <address>` or just the address.
    pub from: String,
    /// Subject.
    pub subject: String,
    /// Server flags of interest.
    pub flags: MailFlags,
    /// The top-level content type is `multipart/mixed`, which usually means attachments.
    pub likely_attachments: bool,
    /// Size in bytes.
    pub size: u32,
}

/// Flags of a mail that matter for sorting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MailFlags {
    /// `\Seen` is set.
    pub seen: bool,
    /// `\Flagged` is set.
    pub flagged: bool,
    /// `$Forwarded` is set.
    pub forwarded: bool,
}

/// An attachment of a mail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttachmentInfo {
    /// File name, if given.
    pub name: Option<String>,
    /// MIME type such as `application/pdf`.
    pub mime: String,
    /// Size of the decoded content in bytes.
    pub size: usize,
}

/// One mail with content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MailDetail {
    /// Header data.
    #[serde(flatten)]
    pub summary: MailSummary,
    /// `To` recipients.
    pub to: Vec<String>,
    /// `Cc` recipients.
    pub cc: Vec<String>,
    /// Plain text body, cut to the requested length.
    pub text: String,
    /// The text was cut.
    pub text_truncated: bool,
    /// Attachments.
    pub attachments: Vec<AttachmentInfo>,
}

/// Fallback MIME type for parts without a usable `Content-Type`.
pub(crate) const OCTET_STREAM: &str = "application/octet-stream";

/// `type/subtype` of a part; parts without a full content type are treated as
/// [`OCTET_STREAM`].
pub(crate) fn mime_of(content_type: Option<&mail_parser::ContentType<'_>>) -> String {
    content_type
        .and_then(|ct| ct.subtype().map(|sub| format!("{}/{sub}", ct.ctype())))
        .unwrap_or_else(|| OCTET_STREAM.to_owned())
}

fn addresses(address: Option<&Address<'_>>) -> Vec<String> {
    address
        .map(|a| {
            a.iter()
                .filter_map(|addr| {
                    let mail = addr.address().filter(|m| !m.is_empty())?;
                    Some(match addr.name() {
                        Some(name) => format!("{name} <{mail}>"),
                        None => mail.to_owned(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn summarize(
    uid: Uid,
    flags: &[String],
    size: u32,
    message: Option<&mail_parser::Message<'_>>,
) -> MailSummary {
    let message_id = message
        .and_then(mail_parser::Message::message_id)
        .and_then(|raw| MessageId::parse(raw).ok());
    let date = message
        .and_then(mail_parser::Message::date)
        .map(mail_parser::DateTime::to_rfc3339);
    let from = addresses(message.and_then(mail_parser::Message::from))
        .into_iter()
        .next()
        .unwrap_or_default();
    let subject = message
        .and_then(mail_parser::Message::subject)
        .unwrap_or_default()
        .to_owned();
    let likely_attachments = message.and_then(|m| m.content_type()).is_some_and(|ct| {
        ct.ctype().eq_ignore_ascii_case("multipart")
            && ct
                .subtype()
                .is_some_and(|s| s.eq_ignore_ascii_case("mixed"))
    });
    let mail_ref = message_id.as_ref().map_or_else(
        || MailRef::from_fallback(date.as_deref().unwrap_or_default(), &from, &subject, size),
        MailRef::from_message_id,
    );
    MailSummary {
        mail_ref,
        uid,
        message_id,
        date,
        from,
        subject,
        flags: MailFlags {
            seen: has_flag(flags, FLAG_SEEN),
            flagged: has_flag(flags, FLAG_FLAGGED),
            forwarded: has_flag(flags, FLAG_FORWARDED),
        },
        likely_attachments,
        size,
    }
}

/// All text parts of the body, in order, separated by a blank line. Mail
/// clients put inline images between text parts; the text after an image is
/// a part of its own.
#[must_use]
pub fn body_text(message: &mail_parser::Message<'_>) -> String {
    (0..message.text_body_count())
        .filter_map(|i| message.body_text(i))
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Builds a summary from fetched headers.
#[must_use]
pub fn summary_from_header(raw: &RawHeader) -> MailSummary {
    let parsed = MessageParser::default().parse_headers(&raw.header);
    summarize(raw.uid, &raw.flags, raw.size, parsed.as_ref())
}

/// Builds the detail view from a complete mail, cutting the text to `max_chars`.
#[must_use]
pub fn detail_from_message(raw: &RawMessage, max_chars: usize) -> MailDetail {
    let parser = MessageParser::default();
    let parsed = parser.parse(&raw.body);
    let summary = summarize(raw.uid, &raw.flags, raw.size, parsed.as_ref());
    let full_text = parsed.as_ref().map(body_text).unwrap_or_default();
    let text_truncated = full_text.chars().count() > max_chars;
    let text = full_text.chars().take(max_chars).collect();
    let attachments = parsed
        .as_ref()
        .map(|m| {
            m.attachments()
                .map(|part| AttachmentInfo {
                    name: part.attachment_name().map(str::to_owned),
                    mime: mime_of(part.content_type()),
                    size: part.len(),
                })
                .collect()
        })
        .unwrap_or_default();
    MailDetail {
        to: addresses(parsed.as_ref().and_then(mail_parser::Message::to)),
        cc: addresses(parsed.as_ref().and_then(mail_parser::Message::cc)),
        summary,
        text,
        text_truncated,
        attachments,
    }
}

/// The decoded content of one attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentData {
    /// Position among the attachments of the mail, starting at 1, in the
    /// order `show` lists them.
    pub index: usize,
    /// File name, if given.
    pub name: Option<String>,
    /// MIME type such as `application/pdf`.
    pub mime: String,
    /// The content as sent, with only the transfer encoding (base64 or
    /// quoted-printable) undone, or why it could not be decoded.
    pub content: Result<Vec<u8>, &'static str>,
}

/// The attachments of a complete mail with their content, in the order of
/// [`MailDetail::attachments`].
#[must_use]
pub fn attachments_of(raw: &RawMessage) -> Vec<AttachmentData> {
    let parser = MessageParser::default();
    parser
        .parse(&raw.body)
        .map(|m| {
            m.attachments()
                .zip(1_usize..)
                .map(|(part, index)| AttachmentData {
                    index,
                    name: part.attachment_name().map(str::to_owned),
                    mime: mime_of(part.content_type()),
                    content: original_content(&raw.body, part),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The content of a part as the sender wrote it: the raw body with only the
/// transfer encoding undone. The parser's own content is not used, because
/// it converts text parts to UTF-8 while a file such as an XML invoice still
/// declares its original character set. A part whose transfer encoding is
/// broken is an error, not a file of encoded text.
fn original_content(raw: &[u8], part: &MessagePart<'_>) -> Result<Vec<u8>, &'static str> {
    if part.is_encoding_problem {
        return Err("its transfer encoding is broken");
    }
    let start = usize::try_from(part.offset_body).unwrap_or(usize::MAX);
    let end = usize::try_from(part.offset_end).unwrap_or(usize::MAX);
    raw.get(start..end)
        .ok_or("its position in the mail is out of range")
        .and_then(|body| match part.encoding {
            Encoding::Base64 => decode_base64(body),
            Encoding::QuotedPrintable => decode_quoted_printable(body),
            Encoding::None => Ok(body.to_vec()),
        })
}

/// Base64 as MIME writes it: line breaks are ignored, padding is optional.
const MIME_BASE64: GeneralPurpose =
    GeneralPurpose::new(&base64::alphabet::STANDARD, PAD_INDIFFERENT);

/// Decodes a base64 body strictly. The parser's own decoder drops an
/// incomplete last group, which would save a truncated file as complete.
fn decode_base64(body: &[u8]) -> Result<Vec<u8>, &'static str> {
    let text: Vec<u8> = body
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    MIME_BASE64
        .decode(text)
        .map_err(|_| "its base64 is invalid or incomplete")
}

/// Decodes a quoted-printable body. Every `=` must start a two-digit hex
/// escape or a soft line break; the parser's decoder accepts an escape cut
/// off at the end (`=2`) and returns the text before it.
fn decode_quoted_printable(body: &[u8]) -> Result<Vec<u8>, &'static str> {
    let complete = body
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'=')
        .all(|(at, _)| {
            let rest = body.get(at.saturating_add(1)..).unwrap_or_default();
            let hex = rest
                .get(..2)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit));
            let soft_break = rest
                .iter()
                .find(|b| !matches!(b, b' ' | b'\t'))
                .is_none_or(|b| matches!(b, b'\r' | b'\n'));
            hex || soft_break
        });
    complete
        .then(|| quoted_printable_decode(body))
        .flatten()
        .ok_or("its quoted-printable is invalid or incomplete")
}

/// Longest file name, in bytes of UTF-8, that [`file_name`] and
/// [`numbered_name`] return, the number included. File systems allow 255
/// bytes per name; the rest is headroom, for example for macOS, which may
/// store a name decomposed and so longer.
pub const MAX_FILE_NAME_BYTES: usize = 200;

/// A file name for an attachment that stays inside the target directory.
///
/// The name comes from the mail, so it is untrusted: only its last path
/// component is kept, control characters and characters that are not
/// allowed in file names on common systems are replaced, leading dots are
/// dropped (no hidden files, no `..`), and the result is cut to
/// [`MAX_FILE_NAME_BYTES`], keeping the extension. Without a usable name,
/// `attachment-<index>` with an extension for the MIME type is used.
#[must_use]
pub fn file_name(attachment: &AttachmentData) -> String {
    let given = attachment
        .name
        .as_deref()
        .and_then(|n| n.rsplit(['/', '\\']).next())
        .unwrap_or_default();
    let cleaned: String = given
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned
        .trim()
        .trim_start_matches('.')
        .trim_end_matches(['.', ' ']);
    if cleaned.is_empty() {
        return format!(
            "attachment-{}.{}",
            attachment.index,
            extension_for(&attachment.mime)
        );
    }
    numbered_name(cleaned, 1)
}

/// File extension for a MIME type; `bin` for unknown types.
fn extension_for(mime: &str) -> &'static str {
    match mime {
        "application/pdf" => "pdf",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "text/plain" => "txt",
        "text/html" => "html",
        "text/calendar" => "ics",
        "message/rfc822" => "eml",
        "application/xml" | "text/xml" => "xml",
        "application/zip" => "zip",
        _ => "bin",
    }
}

/// The name for the `attempt`-th try to save under `name`: `name` itself,
/// then `stem (2).ext`, `stem (3).ext` and so on, so an existing file is
/// never overwritten. The stem is cut at a character boundary so that the
/// whole name, number and extension included, stays within
/// [`MAX_FILE_NAME_BYTES`].
#[must_use]
pub fn numbered_name(name: &str, attempt: usize) -> String {
    let number = if attempt <= 1 {
        String::new()
    } else {
        format!(" ({attempt})")
    };
    let (stem, extension) = split_extension(name);
    let room = MAX_FILE_NAME_BYTES.saturating_sub(number.len().saturating_add(extension.len()));
    let stem = prefix_within(stem, room).trim_end_matches(['.', ' ']);
    format!("{stem}{number}{extension}")
}

/// `name` split into stem and extension (with its dot). Only a short
/// extension after a non-empty stem counts.
fn split_extension(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, extension))
            if !stem.is_empty() && (1..=10).contains(&extension.chars().count()) =>
        {
            name.split_at(stem.len())
        }
        _ => (name, ""),
    }
}

/// The longest prefix of `text` with at most `max` bytes that ends at a
/// character boundary.
fn prefix_within(text: &str, max: usize) -> &str {
    let end = text
        .char_indices()
        .map(|(i, c)| i.saturating_add(c.len_utf8()))
        .take_while(|&end| end <= max)
        .last()
        .unwrap_or(0);
    text.split_at(end).0
}

#[cfg(test)]
#[path = "tests/model.rs"]
pub(crate) mod tests;
