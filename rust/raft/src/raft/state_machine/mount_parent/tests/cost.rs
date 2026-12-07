//! Compare the parent namespace guard on the same ordinary metadata write.
use super::*;
use std::time::Instant;

#[test]
#[ignore = "local latency comparison on isolated redb databases"]
fn ordinary_write_cost_across_mount_parent_sizes() {
    const SAMPLES: usize = 240;
    let tmp = tempfile::tempdir().unwrap();
    let databases = ["ordinary", "empty-parent", "populated-parent"]
        .map(|name| RedbStore::open(&tmp.path().join(name)).unwrap());
    let mut machines = databases
        .each_ref()
        .map(|db| FullStateMachine::new(db).unwrap());
    for sm in &mut machines[1..] {
        assert_eq!(apply(sm, Operation::Found(owner())).status, Status::Founded);
    }
    for index in 0..1024 {
        let path = format!("/reserved/{index:04}");
        let operation = accept(&format!("reserve-{index}"), mount(&path));
        assert_eq!(apply(&mut machines[2], operation).status, Status::Pending);
    }

    let mut latency = [const { Vec::new() }; 3];
    let cmd = Command::SetMetadata {
        key: "/work/item".into(),
        value: crate::zone_manager::encode_file_metadata(
            "/work/item",
            crate::zone_manager::DT_REG,
            "root",
            "",
        ),
    };
    for round in 0..(16 + SAMPLES) {
        for offset in 0..machines.len() {
            let index = (round + offset) % machines.len();
            let sm = &mut machines[index];
            let started = Instant::now();
            assert!(!sm.requires_strong_consistency(&cmd).unwrap());
            let checked = Instant::now();
            assert!(matches!(
                sm.apply(sm.last_applied_index() + 1, &cmd).unwrap(),
                CommandResult::Success
            ));
            if round >= 16 {
                latency[index].push((
                    checked.duration_since(started).as_nanos(),
                    checked.elapsed().as_nanos(),
                ));
            }
        }
    }
    for (label, samples) in ["ordinary", "empty-parent", "1024-reservations"]
        .into_iter()
        .zip(latency)
    {
        assert_eq!(samples.len(), SAMPLES);
        let (mut route, mut commit): (Vec<_>, Vec<_>) = samples.into_iter().unzip();
        route.sort_unstable();
        commit.sort_unstable();
        for percentile in [50, 95, 99] {
            let n = (SAMPLES * percentile).div_ceil(100) - 1;
            println!(
                "{label} p{percentile} route_ns={} apply_ns={}",
                route[n], commit[n]
            );
        }
    }
}
