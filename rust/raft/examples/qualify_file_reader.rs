use nexus_raft::raft::RaftStorage;
fn main() {
    let path = std::env::args_os()
        .nth(1)
        .expect("disposable offline Raft directory");
    RaftStorage::open(path)
        .unwrap()
        .prepare_file_reader()
        .unwrap();
}
