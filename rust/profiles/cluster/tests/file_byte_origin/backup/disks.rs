use super::common;
use std::path::{Path, PathBuf};

pub(super) enum Layout {
    Original,
    Overlapping,
    Separated,
}

pub(super) struct Disks {
    pub(super) legacy: PathBuf,
    pub(super) native: PathBuf,
    data: PathBuf,
    identity: PathBuf,
    plugins: PathBuf,
    trust: PathBuf,
}

impl Disks {
    pub(super) fn new(root: &Path) -> Self {
        let native = root.join("native");
        std::fs::create_dir(&native).unwrap();
        let (plugins, trust) = common::plugins::signed_connector(root);
        Self {
            legacy: root.join("disk"),
            native,
            data: root.join("data"),
            identity: root.join("identity"),
            plugins,
            trust,
        }
    }

    pub(super) fn start(&self, binary: &str, address: &str, layout: Layout) -> common::Daemon {
        let mut args = vec![
            "--data-dir",
            self.data.to_str().unwrap(),
            "--identity-dir",
            self.identity.to_str().unwrap(),
            "--root-path",
            self.legacy.to_str().unwrap(),
            "--bind-addr",
            address,
            "--advertise-addr",
            address,
        ];
        let config = serde_json::json!({"local_root": self.native});
        let driver;
        match layout {
            Layout::Original | Layout::Overlapping => {
                args.extend([
                    "--cluster-init",
                    "library",
                    "--cluster-init-mount",
                    "/shared=library",
                ]);
                if matches!(layout, Layout::Overlapping) {
                    driver = format!("local-connector:library:/shared/files:{config}");
                    args.extend([
                        "--plugin-dir",
                        self.plugins.to_str().unwrap(),
                        "--mount-driver",
                        &driver,
                    ]);
                }
            }
            Layout::Separated => {
                driver = format!("local-connector:media:/mounted:{config}");
                args.extend([
                    "--cluster-init",
                    "library,media",
                    "--cluster-init-mount",
                    "/shared=library,/media=media",
                    "--cluster-init-subtree",
                    "/ordinary=library:/files",
                    "--cluster-init-subtree",
                    "/mounted=media:/files",
                    "--plugin-dir",
                    self.plugins.to_str().unwrap(),
                    "--mount-driver",
                    &driver,
                ]);
            }
        }
        // This home was made by the previous release and has its flat mounts.
        // A node that may upgrade asks for an owned mount at boot, which waits
        // for those mounts to be enrolled. Without the option the declared
        // mount is a flat one too, and the node serves.
        common::Daemon::spawn_binary(
            binary,
            &args,
            &[
                ("RUST_LOG", common::LOG_FILTER),
                ("NEXUS_LOCAL_TRUSTED_KEYS_DIR", self.trust.to_str().unwrap()),
                (common::STORAGE_UPGRADE, "false"),
            ],
        )
    }
}
