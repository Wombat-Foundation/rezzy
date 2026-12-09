//! CLI value parsing for resolver versions, including the unstable ones.

use crate::basespec::rezzy_types::StateResVersion;

#[cfg(feature = "cli")]
impl clap::ValueEnum for StateResVersion {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::V1,
            Self::V2,
            Self::V2_1,
            crate::unstable::v2_1_1::VERSION,
            crate::unstable::v2_1_1::msc4242::VERSION,
            crate::unstable::v2_1_1::cdo::VERSION,
        ]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self.name() {
            "V1" => clap::builder::PossibleValue::new("v1"),
            "V2" => clap::builder::PossibleValue::new("v2"),
            "V2_1" => clap::builder::PossibleValue::new("v2_1"),
            "V2_1_1" => clap::builder::PossibleValue::new("v2_1_1"),
            "V2_2" => clap::builder::PossibleValue::new("v2_2"),
            "V3" => clap::builder::PossibleValue::new("v3"),
            _ => return None,
        })
    }
}
