//! Text a sender chose (a message id, a type, a DID it names), as a log line or
//! a refusal repeats it.

use affinidi_messaging_mediator_common::tasks::forwarding::peer_text::sanitize;

/// Most characters of a text its sender chose that a log line or a refusal
/// repeats.
const SENDER_TEXT_MAX: usize = 512;

/// `text` as a log line or a refusal repeats it: its first
/// [`SENDER_TEXT_MAX`] characters, with an ellipsis where something is
/// missing, and with control characters escaped.
pub(crate) fn sender_text(text: impl std::fmt::Display) -> String {
    let text = text.to_string();
    // At most 4 bytes a character, so `sanitize` cuts nothing more.
    match text.char_indices().nth(SENDER_TEXT_MAX) {
        Some((end, _)) => format!("{}…", sanitize(&text[..end])),
        None => sanitize(&text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_a_sender_chose_is_cut_and_escaped() {
        let type_ = "https://didcomm.org/trust-ping/2.0/ping";
        assert_eq!(sender_text(type_), type_);
        let most = "\u{10348}".repeat(SENDER_TEXT_MAX);
        assert_eq!(sender_text(&most), most);
        let long = sender_text("é".repeat(1_000_000));
        assert_eq!(long, format!("{}…", "é".repeat(SENDER_TEXT_MAX)));
        assert_eq!(sender_text("a\nWARN forged"), "a\\nWARN forged");
    }
}
