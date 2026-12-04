//! Resolve the mount declarations used to initialize a founder.

use anyhow::{Context, Result};
use nexus_raft::zone_manager::MountDecl;
use std::collections::BTreeMap;

/// Prefixes a subsystem has declared it needs raft-replicated.
///
/// Each subsystem owns its own list; this is the composition root's union of
/// them. `a2a` declares its addresses ([`a2a::REPLICATED_PREFIXES`]).
/// [`contracts::SESSIONS_BASE`] is carried here rather than by a crate because
/// it genuinely has no owner in this repo: the bytes are written by the
/// sudocode runtime in the OTHER repo, while the mount has to happen here at
/// boot. `managed_agent` is not its owner either — it has no session-id concept
/// at all (its AgentRegistry pid IS the session handle), so parking the prefix
/// there would be inventing an ownership that does not exist.
fn default_replicated_prefixes() -> impl Iterator<Item = &'static str> {
    a2a::REPLICATED_PREFIXES
        .iter()
        .copied()
        .chain(std::iter::once(contracts::SESSIONS_BASE))
}

/// Reject distinct frontend names configured with the same zone and subtree.
/// Containing subtrees remain useful for exposing a volume inside a wider mount.
pub(super) fn refuse_aliased_subtrees(mounts: &BTreeMap<String, MountDecl>) -> Result<()> {
    let declared: Vec<_> = mounts.iter().collect();
    for (i, (path_a, decl_a)) in declared.iter().enumerate() {
        for (path_b, decl_b) in declared.iter().skip(i + 1) {
            if decl_a.zone == decl_b.zone && decl_a.subtree == decl_b.subtree {
                anyhow::bail!(
                    "mounts {path_a} and {path_b} both expose subtree {} of zone '{}', so \
                     the two paths are one key space under two names — a write under either \
                     is readable under the other, and `readdir` of either answers with \
                     both. Give them different subtrees, or point them at different zones.",
                    decl_a.subtree,
                    decl_a.zone,
                );
            }
        }
    }
    Ok(())
}

pub(super) fn parse_founder_subtree(raw: &str) -> Result<(String, MountDecl)> {
    let (path, target) = raw.split_once('=').context("expected PATH=ZONE:/SUBTREE")?;
    let (zone, subtree) = target.split_once(':').context("expected ZONE:/SUBTREE")?;
    contracts::validate_zone_wire_path(path).context("invalid mount path")?;
    contracts::zone_id::validate_zone_id_for(contracts::zone_id::ZoneIdUse::ExistingRef, zone)
        .context("invalid target zone")?;
    contracts::validate_zone_wire_path(subtree).context("invalid target subtree")?;
    Ok((path.into(), MountDecl::subtree_of(zone, subtree)))
}

/// Resolve each declared mount before checking founder intent or opening a zone.
pub(super) fn declared_mount_targets(
    mounts: &BTreeMap<String, String>,
    subtrees: &[(String, MountDecl)],
) -> Result<BTreeMap<String, MountDecl>> {
    let mut declared: BTreeMap<_, _> = mounts
        .iter()
        .map(|(path, zone)| {
            let subtree = if default_replicated_prefixes().any(|prefix| prefix == path) {
                path.as_str()
            } else {
                contracts::VFS_ROOT
            };
            (path.clone(), MountDecl::subtree_of(zone, subtree))
        })
        .collect();
    for (path, target) in subtrees {
        if let Some(previous) = declared.insert(path.clone(), target.clone()) {
            anyhow::ensure!(
                previous == *target,
                "conflicting mount declarations for {path}"
            );
        }
    }
    Ok(declared)
}

/// The single-zone founder supplies missing subsystem mounts. Joiners discover
/// them from peers and multi-zone founders declare their destinations explicitly.
pub(super) fn with_default_replicated_mounts(
    mut resolved: BTreeMap<String, MountDecl>,
    init_zones: &[String],
) -> BTreeMap<String, MountDecl> {
    let [zone] = init_zones else {
        return resolved;
    };
    // Injected prefixes all land on the SAME zone, so each must say which
    // subtree of it to expose or they alias: `to_zone_key` strips the mount
    // prefix, and three mounts exposing the zone's root make `/agents/win-ai`
    // and `/conversations/win-ai` one key (nexi-lab/nexus-vfs#361 — `readdir
    // /agents` answered with conversation ids). Carried on the DT_MOUNT record
    // from here on, so a restart and a joiner re-apply it rather than re-guess.
    for prefix in default_replicated_prefixes() {
        resolved
            .entry(prefix.to_string())
            .or_insert_with(|| MountDecl::subtree_of(zone, prefix));
    }
    resolved
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mounts(
        pairs: &[(&str, &str)],
    ) -> std::collections::BTreeMap<String, nexus_raft::zone_manager::MountDecl> {
        let targets = pairs
            .iter()
            .map(|(p, t)| ((*p).to_owned(), (*t).to_owned()))
            .collect();
        declared_mount_targets(&targets, &[]).unwrap()
    }

    #[test]
    fn explicit_subtrees_are_canonical_and_conflicting_declarations_are_refused() {
        let target = parse_founder_subtree("/agents=library:/volumes/a").unwrap();
        let repeated = [target.clone(), target.clone()];
        let declared = declared_mount_targets(&Default::default(), &repeated).unwrap();
        assert_eq!(declared["/agents"].subtree, "/volumes/a");
        let legacy = nexus_raft::federation::parse_mounts_str("/agents=library");
        assert!(declared_mount_targets(&legacy.mounts, &[target]).is_err());
        for raw in [
            "/shelf=:/books",
            "/shelf=library:relative",
            "/shelf=library:/books/../other",
            "/shelf=library:/books//a",
        ] {
            assert!(parse_founder_subtree(raw).is_err(), "{raw}");
        }
    }

    /// An operator who SPELLS OUT a replicated prefix gets the same subtree the
    /// injection would have given it.
    ///
    /// The documented duet recipe writes all three out
    /// (`NEXUS_CLUSTER_INIT_MOUNTS='/agents=sharedzone,/conversations=sharedzone,…'`)
    /// and so do the federation integration tests, so "operator wrote it" is
    /// the COMMON case, not an exotic one. Treating those lines as whole-zone
    /// left them aliasing exactly as before while the injected ones were
    /// disjoint — and the boot guard refused the mixture, which is how this was
    /// caught, in CI, on the commit that introduced it.
    #[test]
    fn a_spelled_out_prefix_gets_the_same_subtree_as_an_injected_one() {
        let spelled = with_default_replicated_mounts(
            mounts(&[
                (a2a::A2A_INBOX_BASE, "sharedzone"),
                (a2a::CONVERSATIONS_BASE, "sharedzone"),
                (contracts::SESSIONS_BASE, "sharedzone"),
            ]),
            &["sharedzone".to_string()],
        );
        for prefix in default_replicated_prefixes() {
            assert_eq!(
                spelled.get(prefix).map(|d| d.subtree.as_str()),
                Some(prefix),
                "{prefix} written out by an operator must get its own subtree, \
                 not the whole zone"
            );
        }
        // And the whole thing must therefore boot.
        refuse_aliased_subtrees(&spelled).expect("the documented recipe must not be refused");

        // A path that is NOT a replicated prefix still means the whole zone.
        let other = with_default_replicated_mounts(mounts(&[("/scratch", "other-zone")]), &[]);
        assert_eq!(
            other.get("/scratch").map(|d| d.subtree.as_str()),
            Some("/"),
            "an ordinary mount is still the whole zone"
        );
    }

    /// Two operator mounts of ONE zone are refused, and the shipped topology is
    /// accepted.
    ///
    /// The injected prefixes are disjoint by construction, so the guard exists
    /// for what an operator can still write: two `--cluster-init-mount` lines
    /// naming the same zone both mean the whole zone, and the two paths then
    /// share one key space with nothing erroring anywhere.
    ///
    /// Both directions are asserted because a guard that refuses everything
    /// also passes the first half — the shipped configuration going through is
    /// the half that proves it discriminates.
    #[test]
    fn aliased_subtrees_on_one_zone_refuse_to_boot() {
        // The configuration we actually ship: one zone, three prefixes, each
        // declaring its own subtree.
        let shipped = with_default_replicated_mounts(mounts(&[]), &["sharedzone".to_string()]);
        refuse_aliased_subtrees(&shipped).expect("the shipped topology is disjoint and must boot");

        // Two operator lines naming one zone: both whole-zone, so they alias.
        let aliased = with_default_replicated_mounts(
            mounts(&[("/x", "sharedzone"), ("/y", "sharedzone")]),
            &[],
        );
        let err = refuse_aliased_subtrees(&aliased)
            .expect_err("two whole-zone mounts of one zone must refuse to boot");
        let msg = err.to_string();
        assert!(
            msg.contains("/x") && msg.contains("/y") && msg.contains("sharedzone"),
            "the error must name both mounts and the zone: {msg}"
        );

        // Different zones at the same subtree is fine — nothing is shared.
        let distinct =
            with_default_replicated_mounts(mounts(&[("/x", "zone-a"), ("/y", "zone-b")]), &[]);
        refuse_aliased_subtrees(&distinct).expect("different zones do not share a key space");

        // A whole-zone export may contain a separately mounted subsystem subtree.
        let nested: std::collections::BTreeMap<String, nexus_raft::zone_manager::MountDecl> = [
            (
                "/shared".to_string(),
                nexus_raft::zone_manager::MountDecl::whole_zone("sharedzone"),
            ),
            (
                a2a::A2A_INBOX_BASE.to_string(),
                nexus_raft::zone_manager::MountDecl::subtree_of("sharedzone", a2a::A2A_INBOX_BASE),
            ),
        ]
        .into_iter()
        .collect();
        refuse_aliased_subtrees(&nested)
            .expect("a whole-zone mount beside a subtree mount of it is deliberate nesting");
    }

    /// A joiner must come back UNCHANGED, and this is not a "nothing to do".
    ///
    /// Injecting for a joiner would make `federation_mounts` non-empty, which
    /// flips `zones_set` inside `plan_boot_action` and trips its row-6
    /// split-brain arm ("both `--peers` AND founder intent") — turning an
    /// operator-transparent convenience into "every joiner refuses to boot".
    /// A joiner does not need it regardless: it re-derives the whole topology
    /// from its peers' `DiscoverZones` on each boot.
    #[test]
    fn a_joiner_gets_no_injected_mounts() {
        assert!(
            with_default_replicated_mounts(mounts(&[]), &[]).is_empty(),
            "a node with no declared zones is a joiner — injecting would trip \
             plan_boot_action's row-6 split-brain guard"
        );
    }

    /// The common case: declare a zone, get a working A2A without knowing the
    /// prefix list.
    ///
    /// Asserted by ITERATING `default_replicated_prefixes()` rather than
    /// spelling the paths out, so a prefix added to a subsystem's declaration
    /// is covered here the moment it is added — a hardcoded pair would keep
    /// passing while the new prefix silently went unmounted.
    #[test]
    fn a_single_declared_zone_mounts_every_declared_prefix() {
        let resolved = with_default_replicated_mounts(mounts(&[]), &["sharedzone".to_string()]);
        for prefix in default_replicated_prefixes() {
            let decl = resolved
                .get(prefix)
                .unwrap_or_else(|| panic!("{prefix} must be mounted automatically"));
            assert_eq!(
                decl.zone, "sharedzone",
                "{prefix} must be mounted on the declared zone automatically"
            );
            // And it must say WHICH subtree of that zone. Every injected prefix
            // lands on the same zone, so without this they expose the zone's
            // root three times over and `/agents/win-ai` and
            // `/conversations/win-ai` become one key (nexi-lab/nexus-vfs#361).
            assert_eq!(
                decl.subtree, prefix,
                "{prefix} must expose only its own subtree of the shared zone"
            );
        }
        // Stated as a set, so the aliasing is impossible by construction rather
        // than by three separate assertions that could each be right alone.
        let subtrees: std::collections::BTreeSet<&str> =
            resolved.values().map(|d| d.subtree.as_str()).collect();
        assert_eq!(
            subtrees.len(),
            resolved.len(),
            "two mounts of one zone sharing a subtree is the aliasing itself: {resolved:?}"
        );
        // The A2A addresses and the session store are all covered by that loop;
        // name one of each so a reader sees what the list actually contains.
        assert!(resolved.contains_key(a2a::A2A_INBOX_BASE));
        assert!(resolved.contains_key(a2a::CONVERSATIONS_BASE));
        assert!(resolved.contains_key(contracts::SESSIONS_BASE));
    }

    /// Several zones ⇒ unchanged. Guessing would silently route agent traffic
    /// into the wrong tenant's zone, which is worse than making the operator
    /// write it out.
    #[test]
    fn several_declared_zones_are_left_alone() {
        let declared = mounts(&[]);
        let resolved = with_default_replicated_mounts(
            declared,
            &["tenant-a".to_string(), "tenant-b".to_string()],
        );
        assert!(
            resolved.is_empty(),
            "with two candidate zones there is no principled choice: {resolved:?}"
        );
    }

    /// An explicit operator entry wins; injection only fills gaps.
    #[test]
    fn an_explicit_operator_mount_is_never_overridden() {
        let declared = mounts(&[(a2a::A2A_INBOX_BASE, "other-zone")]);
        let resolved = with_default_replicated_mounts(declared, &["sharedzone".to_string()]);
        assert_eq!(
            resolved.get(a2a::A2A_INBOX_BASE).map(|d| d.zone.as_str()),
            Some("other-zone"),
            "the operator said where /agents goes; injection must not move it"
        );
        // …while the prefixes they did NOT mention are still filled in.
        assert_eq!(
            resolved
                .get(a2a::CONVERSATIONS_BASE)
                .map(|d| d.zone.as_str()),
            Some("sharedzone"),
        );
    }
}
