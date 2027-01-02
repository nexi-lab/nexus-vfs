use super::reader_preparation::node_tls;
use super::*;
use nexus_raft::transport::proto::ListRegisteredAgentsRequest;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registrations_require_a_current_control_zone_snapshot() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let server = PeerServer::start(node_tls(&ca, &key, 7)).await;
    let control = server
        .registry
        .create_zone(
            contracts::CONTROL_ZONE_ID,
            &tokio::runtime::Handle::current(),
        )
        .unwrap();
    let endpoint = server.endpoint.strip_prefix("http://").unwrap();
    let tls = node_tls(&ca, &key, 2);
    let mut client =
        ZoneApiServiceClient::new(connect(endpoint, &ca, tls.cert_pem, tls.key_pem).await);
    let request = || ListRegisteredAgentsRequest {};
    assert!(client
        .list_registered_agents(request())
        .await
        .unwrap()
        .into_inner()
        .agent_names
        .is_empty());

    for (namespace, key) in [
        (contracts::CONTROL_NS_AUTH, "agent:gamma"),
        (contracts::CONTROL_NS_AUTH, "agent:alpha"),
        (contracts::CONTROL_NS_AUTH, "credential-final:gamma"),
        (contracts::CONTROL_NS_AUTH, "unrelated-key-hash"),
        ("other-namespace", "agent:hidden"),
    ] {
        control
            .propose(Command::PutControlState {
                namespace: namespace.into(),
                key: key.into(),
                value: vec![7; 8192],
                if_absent: true,
            })
            .await
            .unwrap();
    }
    let index = control.leader_commit_index().await.unwrap();
    let names = client
        .list_registered_agents(request())
        .await
        .unwrap()
        .into_inner()
        .agent_names;
    assert_eq!(names, ["alpha", "gamma"]);
    assert_eq!(control.leader_commit_index().await.unwrap(), index);

    let (cert, privkey) = generate_agent_cert("alpha", &ca, &key).unwrap();
    let mut agent = ZoneApiServiceClient::new(connect(endpoint, &ca, cert, privkey).await);
    assert_eq!(
        agent
            .list_registered_agents(request())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );

    // The binding is a control operation too: an agent cannot move its own name.
    assert_eq!(
        agent
            .bind_agent_node(nexus_raft::transport::proto::BindAgentNodeRequest {
                agent_name: "alpha".into(),
            })
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );

    // The original voter retains both local records but can no longer form a quorum.
    control
        .propose_conf_change(raft::eraftpb::ConfChangeType::AddNode, 8, Vec::new())
        .await
        .unwrap();
    assert_eq!(
        client
            .list_registered_agents(request())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    drop(control);
    server.shutdown().await;
}
