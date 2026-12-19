use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// Return the actual cdylib chosen by Cargo, including a custom target directory.
pub fn build_library(workspace: &Path, package: &str, library: &str) -> PathBuf {
    let mut build = Command::new(env!("CARGO"));
    build
        .current_dir(workspace)
        .args([
            "build",
            "--locked",
            "-p",
            package,
            "--message-format=json-render-diagnostics",
        ])
        .stderr(Stdio::inherit());
    if !cfg!(debug_assertions) {
        build.arg("--release");
    }
    if let Some(target) = std::env::var_os("CARGO_TARGET_DIR") {
        build.env("CARGO_TARGET_DIR", std::path::absolute(target).unwrap());
    }
    let output = build.output().expect("run Cargo to build test plugin");
    assert!(
        output.status.success(),
        "build of {package} failed: {}",
        output.status
    );
    for line in output
        .stdout
        .split(|&byte| byte == b'\n')
        .filter(|s| !s.is_empty())
    {
        let artifact: serde_json::Value = serde_json::from_slice(line).expect("Cargo JSON message");
        if artifact["reason"] == "compiler-artifact" && artifact["target"]["name"] == library {
            for filename in artifact["filenames"].as_array().unwrap() {
                let path = Path::new(filename.as_str().unwrap());
                if path
                    .extension()
                    .is_some_and(|ext| ext == std::env::consts::DLL_EXTENSION)
                {
                    return path.to_owned();
                }
            }
        }
    }
    panic!("Cargo did not report a shared library for {package}");
}

pub fn stage(root: &Path, library: &Path) -> (PathBuf, PathBuf) {
    let plugins = root.join("plugins");
    let trust = root.join("trust");
    std::fs::create_dir_all(&plugins).unwrap();
    std::fs::create_dir_all(&trust).unwrap();
    let installed = plugins.join(library.file_name().unwrap());
    std::fs::copy(library, &installed).expect("copy built plugin");
    sign_plugin(&installed, &trust);
    (plugins, trust)
}

pub fn signed_connector(root: &Path) -> (PathBuf, PathBuf) {
    static LIBRARY: OnceLock<PathBuf> = OnceLock::new();
    let library = LIBRARY.get_or_init(|| {
        if let Some(path) = std::env::var_os("NEXUS_TEST_LOCAL_CONNECTOR") {
            return PathBuf::from(path);
        }
        let checkout = std::env::var_os("NEXUS_TEST_NEXUS_SOURCE")
            .expect("supply a Nexus checkout in NEXUS_TEST_NEXUS_SOURCE or a built library in NEXUS_TEST_LOCAL_CONNECTOR");
        build_library(Path::new(&checkout), "nexus-local-connector", "nexus_local_connector")
    });
    stage(root, library)
}

pub fn sign_plugin(plugin: &Path, trust: &Path) {
    let key = SigningKey::from_bytes(&[42; 32]);
    let signature = key.sign(&std::fs::read(plugin).unwrap());
    std::fs::write(format!("{}.sig", plugin.display()), signature.to_bytes()).unwrap();
    std::fs::write(
        trust.join("test.pub"),
        base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes()),
    )
    .unwrap();
}
