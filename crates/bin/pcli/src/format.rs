//! Parsing and printing of amounts.

use anyhow::Context as _;
use penumbra_sdk_asset::{asset, Value, STAKING_TOKEN_DENOM};

/// Parses an amount given on the command line.
///
/// A bare number such as `1.5` means that many whole staking tokens. Anything
/// else is a number followed by a denomination, such as a delegation token.
pub fn parse_value(text: &str) -> anyhow::Result<Value> {
    let text = text.trim();
    anyhow::ensure!(!text.is_empty(), "the amount is empty");
    if text.chars().all(|c| c.is_ascii_digit() || c == '.') {
        let unit = STAKING_TOKEN_DENOM.default_unit();
        let amount = unit
            .parse_value(text)
            .with_context(|| format!("'{text}' is not a valid amount"))?;
        // `parse_value` already returns the amount in base units.
        return Ok(Value {
            amount,
            asset_id: unit.id(),
        });
    }
    text.parse::<Value>()
        .with_context(|| format!("'{text}' is not a valid amount"))
}

/// Whether the text is a bare number, with no denomination.
pub fn is_bare_number(text: &str) -> bool {
    let text = text.trim();
    !text.is_empty() && text.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Formats a value with its denomination, using the largest unit that suits it.
pub fn format_value(value: Value, cache: &asset::Cache) -> String {
    value.format(cache)
}

#[cfg(test)]
mod tests {
    use penumbra_sdk_asset::STAKING_TOKEN_ASSET_ID;

    use super::*;

    #[test]
    fn bare_numbers_are_whole_staking_tokens() {
        let unit = STAKING_TOKEN_DENOM.default_unit();
        let one = unit.unit_amount();
        let value = parse_value("2").expect("parse");
        assert_eq!(value.asset_id, *STAKING_TOKEN_ASSET_ID);
        assert_eq!(value.amount, one * 2u64.into());

        // The same amount, written with the display and the base denomination.
        assert_eq!(parse_value(&format!("2{unit}")).expect("parse"), value);
        let base = STAKING_TOKEN_DENOM.base_denom().denom;
        assert_eq!(
            parse_value(&format!("{}{base}", value.amount)).expect("parse"),
            value
        );

        let half = parse_value("0.5").expect("parse");
        assert_eq!(half.amount * 2u64.into(), one);

        assert!(parse_value("").is_err());
        assert!(parse_value("1.2.3").is_err());
        assert!(is_bare_number("10.25"));
        assert!(!is_bare_number(&format!("10{unit}")));

        let cache = asset::Cache::with_known_assets();
        assert_eq!(format_value(value, &cache), format!("2{unit}"));
    }
}
