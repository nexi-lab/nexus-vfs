use super::*;
use crate::raft::state_machine::mount_references::{Change, Decision, Effect, Operation, Receipt};

#[tokio::test]
async fn committed_order_decides_competing_grant_and_retirement() {
    let target = [1; 16];
    let found = Command::MountReference(Operation::Found { target });
    let grant = Command::MountReference(Operation::Transfer {
        target,
        change: Change {
            parent: [2; 16],
            sequence: 1,
            generation: 11,
            effect: Effect::Grant { publication: None },
        },
    });
    let retire = Command::MountReference(Operation::Retire {
        target,
        operation: [3; 16],
    });
    let domain = StorageProtocol::MountReferences;
    let decision = |r: Result<CommandResult>| match r.unwrap() {
        CommandResult::Value(bytes) => bincode::deserialize::<Receipt>(&bytes).unwrap().decision,
        other => panic!("unexpected commit: {other:?}"),
    };
    let (managed, mut driver, _dir) = node(MembershipPolicy::Managed);
    finish(&mut driver, managed.campaign()).await.unwrap();
    assert!(managed
        .submit_storage_command(found.clone(), domain)
        .await
        .is_err());
    for retire_first in [false, true] {
        let (handle, mut driver, _dir) = node(MembershipPolicy::FixedLocal);
        finish(&mut driver, handle.campaign()).await.unwrap();
        assert!(handle.propose(found.clone()).await.is_err());
        let receipt = finish(
            &mut driver,
            handle.submit_storage_command(found.clone(), domain),
        )
        .await;
        assert_eq!(decision(receipt), Decision::Accepted);
        let mut grant = Box::pin(handle.submit_storage_command(grant.clone(), domain));
        let mut retire = Box::pin(handle.submit_storage_command(retire.clone(), domain));
        if retire_first {
            assert!(poll(&mut retire).is_pending());
            assert!(poll(&mut grant).is_pending());
        } else {
            assert!(poll(&mut grant).is_pending());
            assert!(poll(&mut retire).is_pending());
        }
        driver.process_messages();
        while driver.has_ready() {
            assert!(driver.advance().await.unwrap().is_empty());
        }
        let outcomes = (decision(grant.await), decision(retire.await));
        assert_eq!(
            outcomes,
            if retire_first {
                (Decision::Closed, Decision::Accepted)
            } else {
                (Decision::Accepted, Decision::InUse)
            }
        );
    }
}
