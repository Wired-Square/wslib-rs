use mail_parser::PartKind;

use crate::InboundMessage;

/// A message's text body, with `\n` line endings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    pub whole: String,
    pub source: TextSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextSource {
    /// The message's own `text/plain`.
    Plain,
    /// Converted, at least in part, from HTML that had no text version.
    Html,
}

impl InboundMessage<'_> {
    /// The text body, its parts joined when a client split it around an attachment.
    pub fn text(&self) -> Option<Text> {
        let source = self
            .inner
            .text_body()
            .filter(|part| part.is_text())
            .map(|part| match part.kind() {
                PartKind::Html => TextSource::Html,
                _ => TextSource::Plain,
            })
            .reduce(|all, next| if next == TextSource::Html { next } else { all })?;
        let mut whole = String::new();
        for body in self.inner.text_bodies() {
            if !whole.is_empty() && !whole.ends_with('\n') {
                whole.push('\n');
            }
            whole.push_str(&body.replace("\r\n", "\n"));
        }
        Some(Text { whole, source })
    }
}

const ATTRIBUTION_LINES: usize = 4;
const OUTLOOK_HEADER_LINES: usize = 8;
const SIGNATURE_LINES: usize = 10;

impl Text {
    /// The sender's own words, without the quoted message or signature, and
    /// without trailing whitespace.
    ///
    /// When a line contains `marker` anywhere in it, `>` quoting included, the
    /// reply is what precedes that line, less what a client puts at the end of
    /// it: quoted lines, one heading (`On … wrote:`, Outlook's From block or
    /// `-----Original Message-----`), then a signature within its last ten
    /// lines. Nothing above those is touched, but the sender's own last lines
    /// are lost if they are shaped like a heading.
    ///
    /// With no marker, a blank one, or none found, the cut is a heuristic over
    /// English quoting styles.
    pub fn reply(&self, marker: Option<&str>) -> &str {
        let above = marker
            .filter(|marker| !marker.trim().is_empty())
            .and_then(|marker| self.whole.find(marker))
            .map(|at| {
                let line = self.whole[..at]
                    .rfind('\n')
                    .map_or(0, |newline| newline + 1);
                &self.whole[..line]
            });
        let text = above.unwrap_or(&self.whole);
        let lines: Vec<&str> = text.split('\n').collect();
        let kept = if above.is_some() {
            self.without_quote_heading(&lines)
        } else {
            self.without_quote(&lines)
        };
        let len: usize = kept.iter().map(|line| line.len() + 1).sum();
        text[..len.min(text.len())].trim_end()
    }

    fn without_quote<'l, 't>(&self, lines: &'l [&'t str]) -> &'l [&'t str] {
        let cut = (0..lines.len())
            .find(|&at| {
                self.is_signature(lines[at])
                    || is_original_message(lines[at])
                    || is_outlook_block(&lines[at..])
            })
            .unwrap_or(lines.len());
        let end = (0..cut)
            .find(|&at| {
                attribution_len(&lines[at..cut])
                    .is_some_and(|len| !next_is_quoted(&lines[at + len..cut]))
            })
            .unwrap_or(cut);

        let mut kept = &lines[..end];
        let unquoted = without_trailing(kept, |line| is_blank(line) || is_quoted(line));
        if kept[unquoted.len()..].iter().any(|line| is_quoted(line)) {
            let start = attribution_starts(unquoted).next();
            kept = &unquoted[..start.unwrap_or(unquoted.len())];
        }
        match kept {
            [above @ .., rule] if is_rule(rule) => above,
            _ => kept,
        }
    }

    /// `lines` stand above the marker: only their end is the client's.
    fn without_quote_heading<'l, 't>(&self, lines: &'l [&'t str]) -> &'l [&'t str] {
        let mut kept = without_trailing(lines, |line| is_blank(line) || is_quoted(line));
        // Apple Mail quotes its attribution; one above that is the sender's own.
        if !ends_in_quoted_attribution(&lines[kept.len()..]) {
            kept = &kept[..heading_start(kept).unwrap_or(kept.len())];
        }
        kept = without_trailing(kept, is_blank);
        let tail = kept.len().saturating_sub(SIGNATURE_LINES);
        match kept[tail..]
            .iter()
            .rposition(|line| self.is_signature(line))
        {
            Some(at) if !kept[tail + at..].iter().any(|line| is_quoted(line)) => &kept[..tail + at],
            _ => kept,
        }
    }

    fn is_signature(&self, line: &str) -> bool {
        // RFC 3676 section 4.3; converting HTML drops the trailing space.
        line == "-- " || self.source == TextSource::Html && line == "--"
    }
}

fn is_blank(line: &str) -> bool {
    line.trim().is_empty()
}

fn is_quoted(line: &str) -> bool {
    line.trim_start().starts_with('>')
}

fn without_trailing<'l, 't>(lines: &'l [&'t str], skip: fn(&str) -> bool) -> &'l [&'t str] {
    let end = lines.iter().rposition(|line| !skip(line));
    &lines[..end.map_or(0, |at| at + 1)]
}

fn next_is_quoted(lines: &[&str]) -> bool {
    lines
        .iter()
        .find(|line| !is_blank(line))
        .is_some_and(|line| is_quoted(line))
}

/// The line Outlook draws above the message it quotes.
fn is_rule(line: &str) -> bool {
    let line = line.trim();
    line.len() >= 10 && line.bytes().all(|byte| byte == b'_')
}

/// How many lines an `On … wrote:` starting at the first line takes. A digit
/// is asked for because an attribution carries a date and prose rarely does.
fn attribution_len(lines: &[&str]) -> Option<usize> {
    if !lines.first()?.trim_start().starts_with("On ") {
        return None;
    }
    let mut has_digit = false;
    for (at, line) in lines.iter().take(ATTRIBUTION_LINES).enumerate() {
        if is_blank(line) || is_quoted(line) {
            return None;
        }
        has_digit |= line.bytes().any(|byte| byte.is_ascii_digit());
        if line.trim_end().ends_with("wrote:") {
            return has_digit.then_some(at + 1);
        }
    }
    None
}

/// Where an attribution that ends at the last line may start, longest first.
fn attribution_starts(lines: &[&str]) -> impl DoubleEndedIterator<Item = usize> {
    (lines.len().saturating_sub(ATTRIBUTION_LINES)..lines.len())
        .filter(|&at| attribution_len(&lines[at..]) == Some(lines.len() - at))
}

fn ends_in_quoted_attribution(quoted: &[&str]) -> bool {
    let quoted = without_trailing(quoted, |line| is_blank(unquoted(line)));
    let tail = quoted.len().saturating_sub(ATTRIBUTION_LINES);
    let last: Vec<&str> = quoted[tail..].iter().map(|line| unquoted(line)).collect();
    attribution_starts(&last).next().is_some()
}

fn unquoted(line: &str) -> &str {
    line.trim_start_matches(['>', ' '])
}

/// Where the quote heading that ends at the last line starts.
fn heading_start(lines: &[&str]) -> Option<usize> {
    // The shortest attribution, so that a line of the sender's above it stays.
    if let Some(at) = attribution_starts(lines).next_back() {
        return Some(at);
    }
    let (last, above) = lines.split_last()?;
    if is_original_message(last) {
        return Some(above.len());
    }
    if !is_labelled(last, &["sent", "date", "to", "cc", "subject", "importance"]) {
        return None;
    }
    let from = (lines.len().saturating_sub(OUTLOOK_HEADER_LINES)..lines.len())
        .rev()
        .take_while(|&at| !is_blank(lines[at]))
        .find(|&at| is_outlook_block(&lines[at..]))?;
    let has_title = from > 0 && (is_rule(lines[from - 1]) || is_original_message(lines[from - 1]));
    Some(from - usize::from(has_title))
}

fn is_original_message(line: &str) -> bool {
    let line = line.trim();
    line.starts_with("--")
        && line.ends_with("--")
        && line
            .trim_matches('-')
            .trim()
            .eq_ignore_ascii_case("original message")
}

fn is_outlook_block(lines: &[&str]) -> bool {
    if !is_labelled(lines[0], &["from"]) {
        return false;
    }
    let block = || {
        lines
            .iter()
            .take(OUTLOOK_HEADER_LINES)
            .take_while(|line| !is_blank(line))
    };
    block().any(|line| is_labelled(line, &["sent", "date"]))
        && block().any(|line| is_labelled(line, &["subject"]))
}

/// Whether the line is `Label: …`, or `*Label:* …` as bold text converts.
fn is_labelled(line: &str, labels: &[&str]) -> bool {
    line.split_once(':').is_some_and(|(label, _)| {
        let label = label.trim().trim_matches('*');
        labels.iter().any(|known| label.eq_ignore_ascii_case(known))
    })
}
