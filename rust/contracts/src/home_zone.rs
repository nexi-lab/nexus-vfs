//! A node's home zone: the zone a node founds for itself, with itself as the
//! only voter, and every other member of its cluster replicates as a learner.
//!
//! The zone's id and the path it is mounted at are functions of the owner's
//! node id. Every member therefore names any member's home zone without
//! asking, and nothing records which zone belongs to which node. A node id is
//! minted with the data directory and is gone with it, so a node that lost
//! its stores names a different zone: an id is founded once.

use crate::constants::HOME_ZONE_ID_PREFIX;

/// The directory every home zone is mounted under, in each node's own root.
pub const HOME_BASE: &str = "/home";

/// The id of the home zone of the node `node_id`.
pub fn home_zone_id(node_id: u64) -> String {
    format!("{HOME_ZONE_ID_PREFIX}{node_id}")
}

/// The node that owns the home zone `zone_id`; `None` for any other zone.
/// Only the spelling [`home_zone_id`] writes names a home zone.
pub fn home_zone_owner(zone_id: &str) -> Option<u64> {
    let owner = zone_id.strip_prefix(HOME_ZONE_ID_PREFIX)?.parse().ok()?;
    (home_zone_id(owner) == zone_id).then_some(owner)
}

/// The path the home zone of the node `node_id` is mounted at.
pub fn home_path(node_id: u64) -> String {
    format!("{HOME_BASE}/{node_id}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zone_id::{validate_zone_id_for, ZoneIdError, ZoneIdUse};

    #[test]
    fn a_home_zone_id_names_its_owner_and_is_the_id_of_a_data_zone_nobody_chooses() {
        for owner in [0, 7, 4470819905965157501, u64::MAX] {
            let zone = home_zone_id(owner);
            assert_eq!(home_zone_owner(&zone), Some(owner), "{zone}");
            for named in [
                ZoneIdUse::DataZone,
                ZoneIdUse::System,
                ZoneIdUse::ExistingRef,
                ZoneIdUse::RemoteLearned,
            ] {
                assert_eq!(validate_zone_id_for(named, &zone), Ok(()), "{zone}");
            }
            assert_eq!(
                validate_zone_id_for(ZoneIdUse::TenantCreate, &zone),
                Err(ZoneIdError::Derived {
                    prefix: HOME_ZONE_ID_PREFIX
                }),
                "{zone}"
            );
            assert_eq!(home_path(owner), format!("/home/{owner}"));
        }
    }

    #[test]
    fn only_the_written_spelling_names_a_home_zone() {
        for other in [
            "home",
            "home-",
            "home-07",
            "home-+7",
            "home-7-east",
            "home-18446744073709551616",
            "homes-7",
            "sharedzone",
            "root",
        ] {
            assert_eq!(home_zone_owner(other), None, "{other}");
        }
    }
}
