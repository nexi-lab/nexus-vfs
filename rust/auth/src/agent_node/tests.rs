use super::*;
use crate::{mint_agent_authz, revoke_key_hash, AuthKeyRecord, SubjectType};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::Barrier;

#[derive(Default)]
struct Memory(Mutex<BTreeMap<String, Vec<u8>>>);

impl AuthKeyStore for Memory {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AuthKeyStoreError> {
        Ok(self.0.lock().get(key).cloned())
    }
    fn get_linearizable(&self, key: &str) -> Result<Option<Vec<u8>>, AuthKeyStoreError> {
        self.get(key)
    }
    fn put(&self, key: &str, record: &[u8]) -> Result<(), AuthKeyStoreError> {
        self.0.lock().insert(key.into(), record.to_vec());
        Ok(())
    }
    fn put_if_absent_atomic(&self, key: &str, record: &[u8]) -> Result<bool, AuthKeyStoreError> {
        let mut rows = self.0.lock();
        if rows.contains_key(key) {
            return Ok(false);
        }
        rows.insert(key.into(), record.to_vec());
        Ok(true)
    }
    fn delete(&self, key: &str) -> Result<bool, AuthKeyStoreError> {
        Ok(self.0.lock().remove(key).is_some())
    }
    fn list(&self) -> Result<Vec<(String, Vec<u8>)>, AuthKeyStoreError> {
        Ok(self.0.lock().clone().into_iter().collect())
    }
}

fn memory() -> Arc<dyn AuthKeyStore> {
    Arc::new(Memory::default())
}

fn record(name: &str) -> AuthKeyRecord {
    AuthKeyRecord {
        key_id: "key".into(),
        name: name.into(),
        subject_type: SubjectType::Agent,
        subject_id: name.into(),
        is_admin: false,
        revoked: false,
        expires_at_ms: None,
        zone_perms: vec![],
    }
}

#[test]
fn a_name_stays_with_the_node_it_was_issued_to() {
    let store = memory();
    assert_eq!(agent_node(&store, "bob").unwrap(), None);
    mint_agent_authz(&store, record("bob"), 1, false).unwrap();
    let bound = AgentNode {
        node_id: 1,
        generation: 1,
    };
    assert_eq!(agent_node(&store, "bob").unwrap(), Some(bound));

    let before = store.list().unwrap();
    for rotate in [false, true] {
        let refusal = mint_agent_authz(&store, record("bob"), 2, rotate).unwrap_err();
        assert!(
            refusal.to_string().contains("belongs to node 1"),
            "{refusal}"
        );
    }
    assert_eq!(store.list().unwrap(), before);
    mint_agent_authz(&store, record("bob"), 1, true).expect("its own node renews");
    assert_eq!(agent_node(&store, "bob").unwrap(), Some(bound));
    assert!(revoke_key_hash(&store, &key("bob", 1)).is_err());
}

#[test]
fn one_of_several_nodes_claiming_a_name_at_once_gets_it() {
    let store = memory();
    let start = Barrier::new(8);
    let won: Vec<u64> = std::thread::scope(|scope| {
        let claims: Vec<_> = (1..=8)
            .map(|node| {
                let (store, start) = (&store, &start);
                scope.spawn(move || {
                    start.wait();
                    claim_agent_node(store, "bob", node).ok().map(|_| node)
                })
            })
            .collect();
        claims
            .into_iter()
            .filter_map(|claim| claim.join().unwrap())
            .collect()
    });
    assert_eq!(won.len(), 1);
    assert_eq!(
        agent_node(&store, "bob")
            .unwrap()
            .map(|bound| bound.node_id),
        Some(won[0])
    );
}

#[test]
fn a_name_issued_without_a_node_is_claimed_by_nobody() {
    let store = memory();
    store
        .put(&agent_store_key("bob"), &record("bob").encode().unwrap())
        .unwrap();
    assert!(matches!(
        claim_agent_node(&store, "bob", 1),
        Err(AgentNodeError::Unbound)
    ));
    assert_eq!(agent_node(&store, "bob").unwrap(), None);
}

#[test]
fn the_highest_generation_is_the_binding() {
    let store = memory();
    claim_agent_node(&store, "bob", 1).unwrap();
    store
        .put(&key("bob", 2), br#"{"version":1,"node_id":2}"#)
        .unwrap();
    let moved = AgentNode {
        node_id: 2,
        generation: 2,
    };
    assert_eq!(agent_node(&store, "bob").unwrap(), Some(moved));
    assert!(matches!(
        claim_agent_node(&store, "bob", 1),
        Err(AgentNodeError::OtherNode(bound)) if bound == moved
    ));
    // A record this build cannot read decides nothing.
    store
        .put(&key("bob", 3), br#"{"version":2,"node_id":1}"#)
        .unwrap();
    assert!(agent_node(&store, "bob").is_err());
    assert!(claim_agent_node(&store, "bob", 1).is_err());
}

#[test]
fn binding_moves_an_issued_name_and_repeating_it_changes_nothing() {
    let store = memory();
    assert!(matches!(
        bind_agent_node(&store, "bob", 1),
        Err(AgentNodeError::NotIssued)
    ));
    assert!(store.list().unwrap().is_empty());

    mint_agent_authz(&store, record("bob"), 1, false).unwrap();
    for (node_id, generation) in [(1, 1), (2, 2), (2, 2), (1, 3)] {
        assert_eq!(
            bind_agent_node(&store, "bob", node_id).unwrap(),
            AgentNode {
                node_id,
                generation
            }
        );
    }
    assert!(mint_agent_authz(&store, record("bob"), 2, true).is_err());
    mint_agent_authz(&store, record("bob"), 1, true).unwrap();
}

#[test]
fn binding_gives_an_unbound_name_its_first_node() {
    let store = memory();
    store
        .put(&agent_store_key("bob"), &record("bob").encode().unwrap())
        .unwrap();
    assert_eq!(
        bind_agent_node(&store, "bob", 4).unwrap(),
        AgentNode {
            node_id: 4,
            generation: 1
        }
    );
    mint_agent_authz(&store, record("bob"), 4, true).unwrap();
}
