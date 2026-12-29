//! The bytes a write encodes to: a command, its result and an entry of the
//! replication log. A log entry, a forwarded command and a stored row are
//! these bytes, read by every version that shares the log.

use std::io::{Read, Write};

use super::file_format::{
    BodyRef, Change, FileAttributePatch, ImportPage, JournalPosition, Operation, RestoreFile,
    VersionImage, VersionSide,
};
use super::{Command, CommandResult, GuardedRecordMutation, VersionedMetadata};
use crate::raft::replication_log::ReplicationEntry;
use kernel::abc::meta_store::FileAttributeUpdate;

#[derive(Debug)]
enum Sample {
    Command(Command),
    Result(CommandResult),
    Logged(ReplicationEntry),
}

impl Sample {
    fn encode_into(&self, writer: impl Write) {
        match self {
            Self::Command(command) => bincode::serialize_into(writer, command),
            Self::Result(result) => bincode::serialize_into(writer, result),
            Self::Logged(entry) => bincode::serialize_into(writer, entry),
        }
        .unwrap();
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.encode_into(&mut bytes);
        bytes
    }

    fn encoded_size(&self) -> u64 {
        match self {
            Self::Command(command) => bincode::serialized_size(command),
            Self::Result(result) => bincode::serialized_size(result),
            Self::Logged(entry) => bincode::serialized_size(entry),
        }
        .unwrap()
    }

    /// Decode a value of this sample's kind.
    fn decode_from(&self, reader: impl Read) -> Self {
        match self {
            Self::Command(_) => bincode::deserialize_from(reader).map(Self::Command),
            Self::Result(_) => bincode::deserialize_from(reader).map(Self::Result),
            Self::Logged(_) => bincode::deserialize_from(reader).map(Self::Logged),
        }
        .unwrap()
    }
}

const KEY: &str = "/k";
const INCARNATION: [u8; 16] = [0x1c; 16];

fn change() -> Change {
    Change {
        transaction: Some([0x7a; 16]),
        event: [0xe7; 16],
    }
}

/// One value for every byte string a write carries. `bytes(n)` is the
/// content of byte string `n`, so the fields of one value differ. Each value
/// names every field of its type, so a field added to one is added here.
fn samples(bytes: impl Fn(u8) -> Vec<u8>) -> Vec<(&'static str, Sample)> {
    let file = |operation| Sample::Command(Command::FileVersion(operation));
    let guarded = |mutation| {
        Sample::Command(Command::GuardedRecord {
            guard_version: bytes(1),
            mutation,
        })
    };
    vec![
        (
            "SetMetadata",
            Sample::Command(Command::SetMetadata {
                key: KEY.into(),
                value: bytes(1),
            }),
        ),
        (
            "CasSetMetadata",
            Sample::Command(Command::CasSetMetadata {
                key: KEY.into(),
                value: bytes(1),
                expected_version: 7,
            }),
        ),
        (
            "AppendStreamEntry",
            Sample::Command(Command::AppendStreamEntry {
                stream_prefix: KEY.into(),
                data: bytes(1),
            }),
        ),
        (
            "PutControlState",
            Sample::Command(Command::PutControlState {
                namespace: "n".into(),
                key: KEY.into(),
                value: bytes(1),
                if_absent: true,
            }),
        ),
        (
            "WriteVersionedMetadata",
            Sample::Command(Command::WriteVersionedMetadata {
                key: KEY.into(),
                value: bytes(1),
                expected: Some(bytes(2)),
                incarnation: INCARNATION,
            }),
        ),
        (
            "WriteVersionedMetadata, nothing expected",
            Sample::Command(Command::WriteVersionedMetadata {
                key: KEY.into(),
                value: bytes(1),
                expected: None,
                incarnation: INCARNATION,
            }),
        ),
        (
            "AdoptProtectedMetadata",
            Sample::Command(Command::AdoptProtectedMetadata {
                key: KEY.into(),
                expected_image: Some(bytes(1)),
                incarnation: INCARNATION,
            }),
        ),
        (
            "AdoptProtectedMetadata, no image expected",
            Sample::Command(Command::AdoptProtectedMetadata {
                key: KEY.into(),
                expected_image: None,
                incarnation: INCARNATION,
            }),
        ),
        (
            "BindRecordGuard",
            Sample::Command(Command::BindRecordGuard {
                key: KEY.into(),
                expected_image: Some(bytes(1)),
                guard_key: "g".into(),
                guard_version: bytes(2),
                incarnation: INCARNATION,
            }),
        ),
        (
            "GuardedRecord, ReplaceMetadata",
            guarded(GuardedRecordMutation::ReplaceMetadata {
                key: KEY.into(),
                value: bytes(2),
                expected: Some(bytes(3)),
                incarnation: INCARNATION,
            }),
        ),
        (
            "GuardedRecord, Append",
            guarded(GuardedRecordMutation::Append {
                stream_prefix: KEY.into(),
                data: bytes(2),
            }),
        ),
        (
            "RetireRecordGuard",
            Sample::Command(Command::RetireRecordGuard {
                key: KEY.into(),
                expected_version: bytes(1),
                value: bytes(2),
                incarnation: INCARNATION,
            }),
        ),
        (
            "AdmitRecordIoOwner",
            Sample::Command(Command::AdmitRecordIoOwner {
                key: KEY.into(),
                expected_version: bytes(1),
            }),
        ),
        (
            "CreateMetadata",
            Sample::Command(Command::CreateMetadata {
                key: KEY.into(),
                value: bytes(1),
            }),
        ),
        (
            "AppendStreamOnce",
            Sample::Command(Command::AppendStreamOnce {
                stream_prefix: KEY.into(),
                request: [0xa5; 32],
                data: bytes(1),
            }),
        ),
        (
            "CommitStreamFrame",
            Sample::Command(Command::CommitStreamFrame {
                stream_prefix: KEY.into(),
                consumer: [0x62; 32],
                lock_key: "/x".into(),
                lock_id: "a".into(),
                expected: 4,
                now_secs: 7,
            }),
        ),
        (
            "AcquireExclusiveLease",
            Sample::Command(Command::AcquireExclusiveLease {
                path: KEY.into(),
                lock_id: "a".into(),
                ttl_secs: 5,
                holder_info: "n".into(),
                now_secs: 7,
            }),
        ),
        (
            "RenewExclusiveLease",
            Sample::Command(Command::RenewExclusiveLease {
                path: KEY.into(),
                lock_id: "a".into(),
                ttl_secs: 5,
                holder_info: "n".into(),
                now_secs: 7,
            }),
        ),
        (
            "AppendStreamTicket",
            Sample::Command(Command::AppendStreamTicket {
                stream_prefix: KEY.into(),
                request: [0xa5; 32],
                observed_tail: 7,
                data: bytes(1),
            }),
        ),
        ("FileVersion, Start", file(Operation::Start(bytes(1)))),
        (
            "FileVersion, Extend",
            file(Operation::Extend {
                stage: 3,
                offset: 262_144,
                bytes: bytes(1),
            }),
        ),
        (
            "FileVersion, Publish",
            file(Operation::Publish {
                key: KEY.into(),
                attributes: bytes(1),
                stage: 3,
                size: 9,
                expected: Some(BodyRef {
                    id: "b".into(),
                    imported: Some([0x1b; 32]),
                }),
                change: change(),
            }),
        ),
        (
            "FileVersion, ImportPage",
            file(Operation::ImportPage(ImportPage {
                key: KEY.into(),
                attributes: bytes(1),
                created_at_ms: Some(11),
                modified_at_ms: None,
                source_root: [0x50; 32],
                next_page_hash: [0x9a; 32],
                offset: 524_288,
                bytes: bytes(2),
            })),
        ),
        (
            "FileVersion, SetAttributes",
            file(Operation::SetAttributes(
                FileAttributePatch {
                    key: KEY.into(),
                    defaults: bytes(1),
                    update: FileAttributeUpdate {
                        mime_type: Some("m".into()),
                        modified_at_ms: Some(12),
                        content_id: None,
                        size: Some(9),
                        version: None,
                        created_at_ms: None,
                    },
                },
                change(),
            )),
        ),
        (
            "FileVersion, RestoreJournalBody",
            file(Operation::RestoreJournalBody(Box::new(RestoreFile {
                key: KEY.into(),
                participant: [0x9a; 16],
                position: JournalPosition {
                    lineage: [0x11; 16],
                    slot: [0x51; 16],
                    event: [0xe7; 16],
                },
                side: VersionSide::After,
                expected: bincode::deserialize(&version_image(&bytes(1))).unwrap(),
                modified_at_ms: 13,
                change: change(),
            }))),
        ),
        ("Value", Sample::Result(CommandResult::Value(bytes(1)))),
        (
            "ConditionalMetadata",
            Sample::Result(CommandResult::ConditionalMetadata {
                committed: true,
                current: VersionedMetadata {
                    value: Some(bytes(1)),
                    version: Some(bytes(2)),
                },
            }),
        ),
        (
            "ConditionalMetadata, absent",
            Sample::Result(CommandResult::ConditionalMetadata {
                committed: false,
                current: VersionedMetadata {
                    value: None,
                    version: None,
                },
            }),
        ),
        (
            "ReplicationEntry",
            Sample::Logged(ReplicationEntry {
                command: bytes(1),
                timestamp: 14,
                node_id: 15,
            }),
        ),
    ]
}

/// A version image as the format writes it: the length of its metadata, the
/// metadata, and an import root that is absent.
fn version_image(metadata: &[u8]) -> Vec<u8> {
    let mut image = (metadata.len() as u64).to_le_bytes().to_vec();
    image.extend_from_slice(metadata);
    image.push(0);
    assert_eq!(
        *bincode::deserialize::<VersionImage>(&image).unwrap(),
        *metadata
    );
    image
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

/// Byte string `n` of a fixture.
fn short(n: u8) -> Vec<u8> {
    vec![0xb0 + n, 0x0b, n]
}

/// What each sample of `samples(short)` encodes to in the released format.
const FIXTURES: &[(&str, &str)] = &[
    ("SetMetadata", "0000000002000000000000002f6b0300000000000000b10b01"),
    ("CasSetMetadata", "0500000002000000000000002f6b0300000000000000b10b0107000000"),
    ("AppendStreamEntry", "0800000002000000000000002f6b0300000000000000b10b01"),
    ("PutControlState", "0a00000001000000000000006e02000000000000002f6b0300000000000000b10b0101"),
    (
        "WriteVersionedMetadata",
        "0e00000002000000000000002f6b0300000000000000b10b01010300000000000000b20b021c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c",
    ),
    (
        "WriteVersionedMetadata, nothing expected",
        "0e00000002000000000000002f6b0300000000000000b10b01001c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c",
    ),
    (
        "AdoptProtectedMetadata",
        "0f00000002000000000000002f6b010300000000000000b10b011c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c",
    ),
    (
        "AdoptProtectedMetadata, no image expected",
        "0f00000002000000000000002f6b001c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c",
    ),
    (
        "BindRecordGuard",
        "1100000002000000000000002f6b010300000000000000b10b010100000000000000670300000000000000b20b021c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c",
    ),
    (
        "GuardedRecord, ReplaceMetadata",
        "120000000300000000000000b10b010000000002000000000000002f6b0300000000000000b20b02010300000000000000b30b031c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c",
    ),
    (
        "GuardedRecord, Append",
        "120000000300000000000000b10b010100000002000000000000002f6b0300000000000000b20b02",
    ),
    (
        "RetireRecordGuard",
        "1300000002000000000000002f6b0300000000000000b10b010300000000000000b20b021c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c",
    ),
    ("AdmitRecordIoOwner", "1400000002000000000000002f6b0300000000000000b10b01"),
    ("CreateMetadata", "1f00000002000000000000002f6b0300000000000000b10b01"),
    ("AppendStreamOnce", "2000000002000000000000002f6ba5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a50300000000000000b10b01"),
    ("CommitStreamFrame", "2100000002000000000000002f6b626262626262626262626262626262626262626262626262626262626262626202000000000000002f7801000000000000006104000000000000000700000000000000"),
    ("AcquireExclusiveLease", "2200000002000000000000002f6b0100000000000000610500000001000000000000006e0700000000000000"),
    ("RenewExclusiveLease", "2300000002000000000000002f6b0100000000000000610500000001000000000000006e0700000000000000"),
    ("AppendStreamTicket", "2400000002000000000000002f6ba5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a507000000000000000300000000000000b10b01"),
    ("FileVersion, Start", "1a000000000000000300000000000000b10b01"),
    (
        "FileVersion, Extend",
        "1a00000001000000030000000000000000000400000000000300000000000000b10b01",
    ),
    (
        "FileVersion, Publish",
        "1a0000000200000002000000000000002f6b0300000000000000b10b010300000000000000090000000000000001010000000000000062011b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7ae7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7",
    ),
    (
        "FileVersion, ImportPage",
        "1a0000000300000002000000000000002f6b0300000000000000b10b01010b000000000000000050505050505050505050505050505050505050505050505050505050505050509a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a00000800000000000300000000000000b20b02",
    ),
    (
        "FileVersion, SetAttributes",
        "1a0000000500000002000000000000002f6b0300000000000000b10b010101000000000000006d010c00000000000000000109000000000000000000017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7ae7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7",
    ),
    (
        "FileVersion, RestoreJournalBody",
        "1a0000000b00000002000000000000002f6b9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a1111111111111111111111111111111151515151515151515151515151515151e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7010000000300000000000000b10b01000d00000000000000017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7ae7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7",
    ),
    ("Value", "010000000300000000000000b10b01"),
    ("ConditionalMetadata", "0500000001010300000000000000b10b01010300000000000000b20b02"),
    ("ConditionalMetadata, absent", "05000000000000"),
    ("ReplicationEntry", "0300000000000000b10b010e000000000000000f00000000000000"),
];

#[test]
fn a_write_encodes_to_the_bytes_of_the_released_format() {
    let samples = samples(short);
    assert_eq!(samples.len(), FIXTURES.len());
    for ((name, sample), (fixture, encoded)) in samples.iter().zip(FIXTURES) {
        assert_eq!(name, fixture);
        assert_eq!(hex(&sample.encode()), *encoded, "{name}");
        assert_eq!(sample.encoded_size(), (encoded.len() / 2) as u64, "{name}");
        let decoded = sample.decode_from(unhex(encoded).as_slice());
        assert_eq!(format!("{decoded:?}"), format!("{sample:?}"), "{name}");
    }
}

/// A row of the file journal holds the version images a write replaced and
/// left, so its bytes are pinned with the write's.
#[cfg(all(feature = "grpc", has_protos))]
#[test]
fn a_journal_row_encodes_to_the_bytes_of_the_released_format() {
    use super::file_versions::journal::{Entry, FileChangeKind};
    const ROW: &str = "00000000019a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9ae7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e702000000000000002f6b010300000000000000b10b0100010300000000000000b20b0200";
    let image = |n| bincode::deserialize::<VersionImage>(&version_image(&short(n))).unwrap();
    let row = Entry {
        kind: FileChangeKind::Write,
        participant: Some([0x9a; 16]),
        event: [0xe7; 16],
        path: KEY.into(),
        before: Some(image(1)),
        after: Some(image(2)),
    };
    assert_eq!(hex(&bincode::serialize(&row).unwrap()), ROW);
    assert_eq!(bincode::deserialize::<Entry>(&unhex(ROW)).unwrap(), row);
}

#[test]
fn a_replicated_entry_is_read_with_its_trailing_bytes_refused() {
    use bincode::Options;
    let reader = || {
        bincode::options()
            .with_fixint_encoding()
            .reject_trailing_bytes()
    };
    for (name, sample) in samples(short) {
        let Sample::Command(command) = &sample else {
            continue;
        };
        let mut encoded = sample.encode();
        let decoded: Command = reader().deserialize(&encoded).unwrap();
        assert_eq!(format!("{decoded:?}"), format!("{command:?}"), "{name}");
        encoded.push(0);
        assert!(reader().deserialize::<Command>(&encoded).is_err(), "{name}");
    }
}

#[test]
fn a_byte_string_of_any_length_is_its_length_and_then_its_bytes() {
    for length in [0, 1, 255, 256, 65_535, 65_536, 300_000] {
        let value: Vec<u8> = (0..length).map(|at| (at * 31 + 7) as u8).collect();
        // The variant, the key and the value of `SetMetadata`.
        let mut expected = 0u32.to_le_bytes().to_vec();
        expected.extend_from_slice(&(KEY.len() as u64).to_le_bytes());
        expected.extend_from_slice(KEY.as_bytes());
        expected.extend_from_slice(&(length as u64).to_le_bytes());
        expected.extend_from_slice(&value);

        let command = Command::SetMetadata {
            key: KEY.into(),
            value: value.clone(),
        };
        assert_eq!(bincode::serialize(&command).unwrap(), expected, "{length}");
        assert_eq!(
            bincode::serialized_size(&command).unwrap(),
            expected.len() as u64
        );
        match bincode::deserialize(&expected).unwrap() {
            Command::SetMetadata { key, value: read } => {
                assert_eq!(key, KEY);
                assert_eq!(read, value, "{length}");
            }
            other => panic!("{other:?}"),
        }
        // A value cut short is refused, and so is a length with no value.
        if length > 0 {
            assert!(bincode::deserialize::<Command>(&expected[..expected.len() - 1]).is_err());
            let without_value = &expected[..expected.len() - length];
            assert!(bincode::deserialize::<Command>(without_value).is_err());
        }
    }
}

/// Counts the pieces a codec moves its bytes in.
struct Pieces<T>(T, usize);

impl<W: Write> Write for Pieces<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.1 += 1;
        self.0.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl<R: Read> Read for Pieces<R> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.1 += 1;
        self.0.read(bytes)
    }
}

#[test]
fn a_byte_string_passes_the_codec_in_one_piece() {
    /// The length of each byte string a value holds, and the pieces a value's
    /// other fields may take: far fewer than one for each byte.
    const LENGTH: usize = 16 * 1024;
    const PIECES: usize = 256;
    for (name, sample) in samples(|n| vec![n; LENGTH]) {
        let mut written = Pieces(Vec::new(), 0);
        sample.encode_into(&mut written);
        assert!(
            written.1 <= PIECES,
            "{name} is written in {} pieces",
            written.1
        );

        let mut read = Pieces(written.0.as_slice(), 0);
        let decoded = sample.decode_from(&mut read);
        assert_eq!(decoded.encode(), written.0, "{name}");
        assert!(read.1 <= PIECES, "{name} is read in {} pieces", read.1);
    }
}
