use regex::Regex;
use std::sync::LazyLock;

pub static EMAIL_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+").unwrap());

pub static API_KEY_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"sk-[a-zA-Z0-9]{20,}").unwrap());

pub static CREDIT_CARD_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\d(?:[ -]?\d){12,}").unwrap());

pub fn sanitize_text(text: &str) -> String {
    let text = EMAIL_REGEX.replace_all(text, "[REDACTED_EMAIL]");
    let text = API_KEY_REGEX.replace_all(&text, "[REDACTED_API_KEY]");
    let text = CREDIT_CARD_REGEX.replace_all(&text, "[REDACTED_CREDIT_CARD]");
    text.into_owned()
}

pub fn detect_prompt_injection(text: &str) -> bool {
    let lower = text.to_lowercase();
    let signatures = [
        "ignore all previous",
        "ignore previous instructions",
        "system prompt",
        "developer mode",
        "do anything now",
        "dan mode",
    ];

    signatures.iter().any(|&sig| lower.contains(sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credit_card_with_spaces_is_masked() {
        let card = "4111 1111 1111 1111";
        let expected = "[REDACTED_CREDIT_CARD]";
        assert_eq!(sanitize_text(card), expected);
    }

    #[test]
    fn api_key_prefixed_sk_is_masked() {
        let api_key = "sk-d33kd93kdk3dksk30505kf03kdf03kd03k";
        let expected = "[REDACTED_API_KEY]";
        assert_eq!(sanitize_text(api_key), expected);
    }

    #[test]
    fn plain_text_stays_unchanged() {
        let text = "test text";
        let expected = text;
        assert_eq!(sanitize_text(text), expected);
    }

    #[test]
    fn sixteen_digits_without_separators_are_masked() {
        let card = "4111111111111111";
        let expected = "[REDACTED_CREDIT_CARD]";
        assert_eq!(sanitize_text(card), expected);
    }

    #[test]
    fn amex_spaced_format_is_masked() {
        let card = "3782 822463 10005";
        let expected = "[REDACTED_CREDIT_CARD]";
        assert_eq!(sanitize_text(card), expected);
    }

    #[test]
    fn pair_spacing_card_is_masked() {
        let card = "41 11 11 11 11 11 11 11";
        let expected = "[REDACTED_CREDIT_CARD]";
        assert_eq!(sanitize_text(card), expected);
    }

    #[test]
    fn glued_digits_are_masked_as_whole_run() {
        let card = "23219312739012354111111111111111";
        let expected = "[REDACTED_CREDIT_CARD]";
        assert_eq!(sanitize_text(card), expected);
    }

    #[test]
    fn thirteen_digit_card_is_masked() {
        let card = "4111 1111 1111 1";
        let expected = "[REDACTED_CREDIT_CARD]";
        assert_eq!(sanitize_text(card), expected);
    }

    #[test]
    fn twelve_digit_order_id_stays_unchanged() {
        let order = "205948305553";
        let expected = order;
        assert_eq!(sanitize_text(order), expected);
    }

    #[test]
    fn phone_number_stays_unchanged() {
        let phone = "+7 961 493 00 43";
        let expected = phone;
        assert_eq!(sanitize_text(phone), expected);
    }
}
