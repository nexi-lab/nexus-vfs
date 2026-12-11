use super::{common, initialize, mint_reader, operator};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn published_same_zone_subtree_serves_its_target() {
    check_alias("/books", "/books/editions", Storage::Published).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn published_same_zone_root_serves_its_target() {
    check_alias("/", "/editions", Storage::Published).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn same_zone_redirect_writes_the_native_disk_at_its_declared_target() {
    check_alias("/books", "/books/editions", Storage::Native).await;
}

enum Storage {
    Published,
    Native,
}

async fn check_alias(target: &str, editions: &str, storage: Storage) {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let data = home.join("data");
    let disk = home.join("disk");
    let disk_book = disk.join("editions").join("book");
    let connector = match storage {
        Storage::Published => {
            let created = initialize(home, &data).output().unwrap();
            assert!(
                created.status.success(),
                "{}",
                String::from_utf8_lossy(&created.stderr)
            );
            None
        }
        Storage::Native => {
            std::fs::create_dir_all(disk_book.parent().unwrap()).unwrap();
            std::fs::write(&disk_book, b"disk original").unwrap();
            Some(common::plugins::signed_connector(home))
        }
    };
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let budget = Duration::from_secs(60);
    let boot = || {
        let mut command = operator(home, &data);
        command.args([
            "--bind-addr",
            &address,
            "--advertise-addr",
            &address,
            "--cluster-init",
            "library",
            "--cluster-init-subtree",
            "/desk=library:/users",
            "--cluster-init-subtree",
            &format!("/desk/alias=library:{target}"),
            "--cluster-init-subtree",
            &format!("/shelf=library:{editions}"),
        ]);
        if let Some((plugins, trust)) = &connector {
            command
                .env("NEXUS_LOCAL_TRUSTED_KEYS_DIR", trust)
                .arg("--plugin-dir")
                .arg(plugins)
                .args([
                    "--mount-driver",
                    &format!(
                        "local-connector:library:/desk/alias:{}",
                        serde_json::json!({"local_root": disk})
                    ),
                ]);
        }
        common::Daemon::from_child(command.spawn().unwrap())
    };
    let mut first = boot();
    first.wait_ready(budget).await.unwrap();
    drop(first);
    let agent = mint_reader(home, &data);
    let visible = "/desk/alias/editions/book";
    let original = "/shelf/book";
    for read_existing in [false, true] {
        let mut daemon = boot();
        daemon.wait_ready(budget).await.unwrap();
        let mut client = common::Vfs::connect_as_agent(port, &agent, budget).await;
        if !read_existing {
            if connector.is_some() {
                assert_eq!(
                    client.read_file(original, "").await.unwrap(),
                    b"disk original"
                );
            }
            client.write_file(original, b"first", "").await.unwrap();
            assert_eq!(client.read_file(visible, "").await.unwrap(), b"first");
            client.write_file(visible, b"second", "").await.unwrap();
        }
        for path in [original, visible] {
            assert_eq!(
                client.read_file(path, "").await.unwrap(),
                b"second",
                "{path}"
            );
        }
        if connector.is_some() {
            assert_eq!(std::fs::read(&disk_book).unwrap(), b"second");
        }
    }
    let report = operator(home, &data)
        .args(["doctor", "--zone", "library", "--mounts"])
        .output()
        .unwrap();
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let inventory: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    let alias = inventory["published_mounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["path"] == "/users/alias")
        .unwrap();
    assert_eq!(alias["target_zone"], "library");
    assert_eq!(alias["target_subtree"], target);
    assert_eq!(alias["driver_declaration"], false);
}
