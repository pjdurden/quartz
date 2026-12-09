pub mod denom_metadata_by_asset {
    use quartz_asset::asset;
    use std::string::String;

    pub fn prefix() -> &'static str {
        "shielded_pool/assets/"
    }

    pub fn by_asset_id(asset_id: &asset::Id) -> String {
        format!("shielded_pool/assets/{asset_id}/denom")
    }
}

/// The encrypted memo of the transaction being executed, if it has one.
pub fn current_memo() -> &'static str {
    "shielded_pool/current_memo"
}

pub fn pending_notes() -> &'static str {
    "shielded_pool/pending_notes"
}

pub fn shielded_pool_params() -> &'static str {
    "shielded_pool/params"
}
