/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A message body made ready for a device: the HTML of several body parts
//! as one document, its charset declaration matched to the UTF-8 it is
//! sent in, and bodies cut short only where the cut leaves something a
//! client can still read ([MS-ASAIRS] 2.2.2.40.2, `TruncationSize`).
//!
//! The HTML itself is left as the sender wrote it: Outlook's Word markup,
//! conditional comments, VML and styles all reach the device untouched,
//! as they reach it over IMAP.

use std::borrow::Cow;

/// One displayable part of a message, in the order of its `htmlBody`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part<'a> {
    Html(&'a str),
    Plain(&'a str),
}

/// The parts as one HTML document. A single HTML part comes back exactly
/// as it is. With more parts (a disclaimer a gateway added as its own
/// part, a second HTML part in a multipart/mixed), the first HTML part's
/// document holds them all: each later part's body goes in before its
/// `</body>`, without that part's own `<html>`/`<head>` (whose styles
/// would otherwise apply to the whole message), and a plain part as
/// escaped, pre-wrapped text. Concatenating whole documents instead would
/// leave a client several `<html>` documents in one string.
pub fn html_document(parts: &[Part<'_>]) -> String {
    if let [Part::Html(html)] = parts {
        return (*html).to_string();
    }
    let first_html = parts.iter().find_map(|part| match part {
        Part::Html(html) => Some(*html),
        Part::Plain(_) => None,
    });
    let (open, close) = match first_html {
        Some(html) => {
            let (start, end) = body_span(html);
            (&html[..start], &html[end..])
        }
        None => ("", ""),
    };
    let mut out = String::with_capacity(parts.iter().map(|p| p.len()).sum::<usize>() + 64);
    out.push_str(open);
    for part in parts {
        match part {
            Part::Html(html) => {
                let (start, end) = body_span(html);
                out.push_str(&html[start..end]);
            }
            Part::Plain(text) => {
                out.push_str("<div style=\"white-space:pre-wrap\">");
                escape_into(text, &mut out);
                out.push_str("</div>");
            }
        }
    }
    out.push_str(close);
    out
}

impl Part<'_> {
    fn len(&self) -> usize {
        match self {
            Part::Html(text) | Part::Plain(text) => text.len(),
        }
    }
}

/// Where the content of an HTML document's `<body>` starts and ends: after
/// the `<body ...>` tag and before the last `</body`. A fragment without a
/// body tag is all content.
fn body_span(html: &str) -> (usize, usize) {
    let bytes = html.as_bytes();
    let mut start = 0;
    let mut from = 0;
    while let Some(at) = find_ci(bytes, b"<body", from) {
        // `<body>` or `<body attr...>`, not `<bodyfoo>`.
        let next = bytes.get(at + 5).copied().unwrap_or(b'>');
        if next == b'>' || next == b'/' || next.is_ascii_whitespace() {
            start = tag_end(bytes, at).unwrap_or(html.len());
            break;
        }
        from = at + 5;
    }
    let end = rfind_ci(bytes, b"</body", start).unwrap_or(html.len());
    (start, end.max(start))
}

/// `text` with `&`, `<` and `>` escaped, added to `out`.
fn escape_into(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
}

/// The document with the charset of each `<meta>` tag set to UTF-8, the
/// encoding the text is decoded to and sent in (`InternetCPID` 65001). A
/// leftover `charset=windows-1252` would have a client read the UTF-8 of
/// every quote mark and non-breaking space as two or three wrong letters.
pub fn utf8_charset(html: &str) -> Cow<'_, str> {
    let bytes = html.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut from = 0;
    while let Some(at) = find_ci(bytes, b"<meta", from) {
        let Some(end) = tag_end(bytes, at) else {
            break;
        };
        from = end;
        let Some(name) = find_ci(&bytes[..end], b"charset", at) else {
            continue;
        };
        let mut pos = name + 7;
        while pos < end && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'=') {
            continue;
        }
        pos += 1;
        while pos < end && (bytes[pos].is_ascii_whitespace() || matches!(bytes[pos], b'"' | b'\''))
        {
            pos += 1;
        }
        let value_end = (pos..end)
            .find(|&i| {
                matches!(bytes[i], b'"' | b'\'' | b';' | b'>' | b'/')
                    || bytes[i].is_ascii_whitespace()
            })
            .unwrap_or(end);
        if html[pos..value_end].eq_ignore_ascii_case("utf-8") || pos == value_end {
            continue;
        }
        let out = out.get_or_insert_with(|| String::with_capacity(html.len()));
        out.push_str(&html[copied..pos]);
        out.push_str("utf-8");
        copied = value_end;
    }
    match out {
        Some(mut out) => {
            out.push_str(&html[copied..]);
            Cow::Owned(out)
        }
        None => Cow::Borrowed(html),
    }
}

/// HTML cut to at most `limit` bytes where the cut leaves whole markup: at
/// the end of a tag, after a comment (Outlook's `<!--[if gte mso 9]>`
/// blocks are comments) or after a `<style>`, `<script>`, `<title>` or
/// `<textarea>` with its closing tag, or at a space between words. Never
/// inside a tag, a comment or a style sheet, where everything after would
/// be swallowed by the open construct (an unclosed `<style>` hides the
/// whole message).
pub fn cut_html(html: &str, limit: usize) -> &str {
    if html.len() <= limit {
        return html;
    }
    let bytes = html.as_bytes();
    let mut safe = 0;
    let mut i = 0;
    while i < bytes.len() && i <= limit {
        match bytes[i] {
            b'<' => {
                let end = if bytes[i..].starts_with(b"<!--") {
                    find_ci(bytes, b"-->", i + 4).map(|at| at + 3)
                } else {
                    tag_end(bytes, i).and_then(|after| match raw_text_element(bytes, i) {
                        Some(name) => closing_tag_end(bytes, name, after),
                        None => Some(after),
                    })
                };
                match end {
                    Some(end) if end <= limit => {
                        safe = end;
                        i = end;
                    }
                    _ => break,
                }
            }
            b' ' | b'\t' | b'\r' | b'\n' => {
                safe = i;
                i += 1;
            }
            _ => i += 1,
        }
    }
    &html[..safe]
}

/// A MIME message cut to at most `limit` bytes before a part boundary, so
/// each part sent is whole: the HTML of a message with a large picture or
/// attachment arrives complete, and only the parts after the cut are left
/// out. With no boundary below the limit, the cut is at a line end
/// (encoded text stays whole lines).
pub fn cut_mime(mime: &[u8], limit: usize) -> &[u8] {
    if mime.len() <= limit {
        return mime;
    }
    let boundaries = boundaries(mime);
    let mut last_line = 0;
    let mut last_boundary = 0;
    let mut line = 0;
    while line <= limit {
        if line > 0 && is_delimiter(&mime[line..], &boundaries) {
            last_boundary = line;
        }
        last_line = line;
        match mime[line..].iter().position(|&b| b == b'\n') {
            Some(at) => line += at + 1,
            None => break,
        }
    }
    let end = if last_boundary > 0 {
        last_boundary
    } else {
        last_line
    };
    &mime[..end]
}

/// The `boundary` parameters of a message's Content-Type headers.
fn boundaries(mime: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = find_ci(mime, b"boundary=", from) {
        let mut pos = at + 9;
        let quoted = mime.get(pos) == Some(&b'"');
        if quoted {
            pos += 1;
        }
        let end = (pos..mime.len())
            .find(|&i| {
                let b = mime[i];
                if quoted {
                    b == b'"' || b == b'\r' || b == b'\n'
                } else {
                    b == b';' || b.is_ascii_whitespace()
                }
            })
            .unwrap_or(mime.len());
        if end > pos {
            out.push(&mime[pos..end]);
        }
        from = end;
    }
    out
}

/// Whether a line is a part delimiter (`--boundary`) of one of
/// `boundaries`.
fn is_delimiter(line: &[u8], boundaries: &[&[u8]]) -> bool {
    line.starts_with(b"--")
        && boundaries.iter().any(|boundary| {
            line[2..].starts_with(boundary)
                && line
                    .get(2 + boundary.len())
                    .is_none_or(|&b| matches!(b, b'\r' | b'\n' | b'-' | b' ' | b'\t'))
        })
}

/// The index after the `>` that ends the tag opened at `start`, with
/// quoted attribute values skipped.
fn tag_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut quote = None;
    let mut previous = b'<';
    for (offset, &b) in bytes[start + 1..].iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'>' => return Some(start + 1 + offset + 1),
            // A quote opens a value only right after `=`, so an apostrophe
            // in an unquoted value doesn't run on.
            None if matches!(b, b'"' | b'\'') && previous == b'=' => quote = Some(b),
            None => {}
        }
        if !b.is_ascii_whitespace() {
            previous = b;
        }
    }
    None
}

/// The name of the element opened at `start` when its content is raw
/// text (markup inside is not markup).
fn raw_text_element(bytes: &[u8], start: usize) -> Option<&'static str> {
    let name_end = bytes[start + 1..]
        .iter()
        .position(|b| !b.is_ascii_alphanumeric())
        .map_or(bytes.len(), |at| start + 1 + at);
    let name = &bytes[start + 1..name_end];
    ["style", "script", "title", "textarea", "xmp"]
        .into_iter()
        .find(|raw| name.eq_ignore_ascii_case(raw.as_bytes()))
}

/// The index after the closing tag of raw-text element `name`, searching
/// from `from`.
fn closing_tag_end(bytes: &[u8], name: &str, from: usize) -> Option<usize> {
    let mut needle = Vec::with_capacity(name.len() + 2);
    needle.extend_from_slice(b"</");
    needle.extend_from_slice(name.as_bytes());
    let at = find_ci(bytes, &needle, from)?;
    tag_end(bytes, at)
}

/// The first position of ASCII `needle` (lower case) in `hay` at or after
/// `from`, ignoring ASCII case.
fn find_ci(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= hay.len() || needle.len() > hay.len() - from {
        return None;
    }
    (from..=hay.len() - needle.len())
        .find(|&i| hay[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

/// The last position of ASCII `needle` in `hay` at or after `from`,
/// ignoring ASCII case.
fn rfind_ci(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= hay.len() || needle.len() > hay.len() - from {
        return None;
    }
    (from..=hay.len() - needle.len())
        .rev()
        .find(|&i| hay[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_parser::{MessageParser, MimeHeaders};

    /// An Outlook reply chain: Word HTML in windows-1252 with conditional
    /// comments, VML, MsoNormal styles, "EXTERNAL E-MAIL" banner tables and
    /// six quoted messages, a picture by Content-ID, and a disclaimer a
    /// gateway added as its own part.
    const CHAIN: &[u8] =
        include_bytes!("../../../../tests/resources/activesync/outlook-reply-chain.eml");

    /// The message's HTML parts as JMAP's `htmlBody` lists them, decoded.
    fn chain_parts() -> Vec<(bool, String)> {
        let message = MessageParser::default().parse(CHAIN).expect("parses");
        message
            .html_bodies()
            .filter(|part| part.content_type().is_some_and(|ct| ct.c_type == "text"))
            .map(|part| {
                (
                    part.is_text_html(),
                    part.text_contents().expect("text").to_string(),
                )
            })
            .collect()
    }

    fn as_parts(parts: &[(bool, String)]) -> Vec<Part<'_>> {
        parts
            .iter()
            .map(|(html, text)| {
                if *html {
                    Part::Html(text)
                } else {
                    Part::Plain(text)
                }
            })
            .collect()
    }

    /// Whether `html` ends with all its markup closed: no tag, comment,
    /// conditional comment or style sheet left open.
    fn closed(html: &str) -> bool {
        let opens = |needle: &str| html.matches(needle).count();
        let last_open = html.rfind('<');
        opens("<!--") == opens("-->")
            && html.to_ascii_lowercase().matches("<style").count()
                == html.to_ascii_lowercase().matches("</style").count()
            && last_open.is_none_or(|at| html[at..].contains('>'))
    }

    #[test]
    fn one_html_part_is_sent_as_it_is() {
        let parts = chain_parts();
        let html = &parts
            .iter()
            .find(|(html, _)| *html)
            .expect("an HTML part")
            .1;
        assert_eq!(html_document(&[Part::Html(html)]), *html);
        // Already UTF-8: not a byte changes.
        let utf8 = html.replace("charset=windows-1252", "charset=utf-8");
        assert!(matches!(utf8_charset(&utf8), Cow::Borrowed(_)));
    }

    #[test]
    fn several_parts_make_one_document() {
        let parts = chain_parts();
        assert_eq!(
            parts.iter().map(|(html, _)| *html).collect::<Vec<_>>(),
            [true, false],
            "the HTML and the gateway's disclaimer"
        );
        let html = &parts[0].1;
        let document = html_document(&as_parts(&parts));
        // One document: one <html>, one <head>, one <body>.
        for tag in ["<html", "<head>", "<body", "</body>", "</html>"] {
            assert_eq!(document.matches(tag).count(), 1, "{tag} in {document}");
        }
        // The sender's HTML is all there, unchanged, up to its </body>.
        let body_end = html.rfind("</body>").expect("</body>");
        assert!(document.starts_with(&html[..body_end]));
        assert!(document.ends_with(&html[body_end..]));
        // The disclaimer is inside the body, as text.
        let disclaimer = &document[body_end..document.len() - (html.len() - body_end)];
        assert!(disclaimer.starts_with("<div style=\"white-space:pre-wrap\">"));
        assert!(disclaimer.contains(
            "CONFIDENTIALITY NOTICE: This e-mail &lt;and&gt; its attachments are for the \
             named recipient &amp; no one else."
        ));
    }

    #[test]
    fn the_charset_says_utf8() {
        let html = &chain_parts()[0].1;
        let sent = utf8_charset(html);
        assert_eq!(
            sent.as_ref(),
            html.replace(
                "content=\"text/html; charset=windows-1252\"",
                "content=\"text/html; charset=utf-8\""
            )
        );
        // The decoded text keeps its quote marks and spaces.
        assert!(sent.contains("I\u{2019}m free about 30 minutes"));
        assert!(sent.contains("Word\u{a0}spaces"));
        assert_eq!(
            utf8_charset(r#"<META charset='ISO-8859-1'><p>x</p>"#),
            r#"<META charset='utf-8'><p>x</p>"#
        );
        assert_eq!(utf8_charset("<p>charset=x</p>"), "<p>charset=x</p>");
    }

    #[test]
    fn html_is_cut_only_where_its_markup_is_whole() {
        let parts = chain_parts();
        let document = html_document(&as_parts(&parts));
        for limit in (0..document.len()).step_by(7) {
            let cut = cut_html(&document, limit);
            assert!(cut.len() <= limit, "longer than {limit}");
            assert!(document.starts_with(cut));
            assert!(
                closed(cut),
                "cut at {limit} leaves markup open: …{}",
                &cut[cut.len().saturating_sub(80)..]
            );
        }
        // Inside the style sheet the cut goes back before <style>, never
        // into it; inside the body it stays close to the limit.
        let style = document.find("<style><!--").expect("style");
        assert!(cut_html(&document, style + 200).len() <= style);
        let limit = document.len() / 2;
        assert!(cut_html(&document, limit).len() + 600 > limit);
        assert_eq!(cut_html(&document, document.len()), document);
        assert_eq!(cut_html("<p title='a > b'>x y</p>", 14), "");
        assert_eq!(
            cut_html("<p title='a > b'>x y</p>", 19),
            "<p title='a > b'>x"
        );
    }

    #[test]
    fn mime_is_cut_between_whole_parts() {
        let text = std::str::from_utf8(CHAIN).expect("ASCII");
        let html_end = text.find("\r\n--_alt_--").expect("end of the HTML part");
        let picture = text.find("Content-Type: image/png").expect("the picture");
        // A limit in the middle of the picture: everything before the
        // picture's part, the HTML whole.
        let cut = cut_mime(CHAIN, picture + 10_000);
        let cut = std::str::from_utf8(cut).expect("ASCII");
        assert!(cut.ends_with("\r\n"));
        assert!(cut.len() > html_end && cut.len() < picture);
        assert!(text[cut.len()..].starts_with("--_related_\r\n"));
        // A limit inside the HTML: before the HTML part's delimiter.
        let html_start = text
            .find("--_alt_\r\nContent-Type: text/html")
            .expect("html");
        assert_eq!(cut_mime(CHAIN, html_start + 500).len(), html_start);
        // Under the limit: all of it, the same bytes.
        assert_eq!(cut_mime(CHAIN, CHAIN.len()), CHAIN);
        // No boundary: at a line end.
        assert_eq!(
            cut_mime(b"Subject: a\r\n\r\nline one\r\nline two\r\n", 26),
            b"Subject: a\r\n\r\nline one\r\n"
        );
    }
}
