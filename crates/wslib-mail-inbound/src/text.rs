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

impl Text {
    /// The sender's own words, without the quoted message or signature, and
    /// without trailing whitespace.
    ///
    /// When a line contains `marker` anywhere in it, `>` quoting included, the
    /// reply is exactly what precedes that line, an attribution such as
    /// `On … wrote:` included. With no marker, a blank one, or none found, the
    /// cut is a heuristic over English quoting styles.
    pub fn reply(&self, marker: Option<&str>) -> &str {
        let marked = marker
            .filter(|marker| !marker.trim().is_empty())
            .and_then(|marker| self.whole.find(marker))
            .map(|at| {
                self.whole[..at]
                    .rfind('\n')
                    .map_or(0, |newline| newline + 1)
            });
        let end = marked.unwrap_or_else(|| self.own_words_end());
        self.whole[..end].trim_end()
    }

    fn own_words_end(&self) -> usize {
        let mut offset = 0;
        let (starts, lines): (Vec<usize>, Vec<&str>) = self
            .whole
            .split('\n')
            .map(|line| {
                let start = offset;
                offset += line.len() + 1;
                (start, line)
            })
            .unzip();

        let cut = (0..lines.len())
            .find(|&at| self.is_signature(lines[at]) || is_outlook_quote(&lines[at..]))
            .unwrap_or(lines.len());
        let mut end = (0..cut)
            .find(|&at| {
                attribution_len(&lines[at..cut])
                    .is_some_and(|len| !next_is_quoted(&lines[at + len..cut]))
            })
            .unwrap_or(cut);

        let unquoted = lines[..end]
            .iter()
            .rposition(|line| !is_blank(line) && !is_quoted(line))
            .map_or(0, |at| at + 1);
        if lines[unquoted..end].iter().any(|line| is_quoted(line)) {
            end = (unquoted.saturating_sub(ATTRIBUTION_LINES)..unquoted)
                .find(|&at| attribution_len(&lines[at..unquoted]) == Some(unquoted - at))
                .unwrap_or(unquoted);
        }
        if end > 0 && is_rule(lines[end - 1]) {
            end -= 1;
        }
        starts.get(end).copied().unwrap_or(self.whole.len())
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

fn is_outlook_quote(lines: &[&str]) -> bool {
    let line = lines[0].trim();
    if line.starts_with("--") && line.ends_with("--") {
        return line
            .trim_matches('-')
            .trim()
            .eq_ignore_ascii_case("original message");
    }
    if !is_labelled(line, &["from"]) {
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
