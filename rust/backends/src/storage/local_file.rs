use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use contracts::FileRange;
use kernel::abc::object_store::{ContentRead, StorageError};

pub(super) fn read_range(
    path: &Path,
    content_id: &str,
    range: FileRange,
) -> Result<ContentRead, StorageError> {
    let read_error = |error: std::io::Error| match error.kind() {
        std::io::ErrorKind::NotFound => StorageError::NotFound(content_id.to_owned()),
        _ => StorageError::IOError(error),
    };
    if range == FileRange::WHOLE {
        let bytes = std::fs::read(path).map_err(read_error)?;
        return Ok(ContentRead {
            size: bytes.len() as u64,
            bytes,
        });
    }
    let mut file = File::open(path).map_err(read_error)?;
    let metadata = file.metadata().map_err(StorageError::IOError)?;
    if metadata.is_dir() {
        return Err(StorageError::IOError(
            std::io::ErrorKind::IsADirectory.into(),
        ));
    }
    // Some virtual files report a zero size yet supply bytes when read.
    // Streaming sources also cannot be addressed by seek and stat.
    if !metadata.is_file() || metadata.len() == 0 {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(StorageError::IOError)?;
        return Ok(ContentRead {
            size: bytes.len() as u64,
            bytes: range.select(bytes),
        });
    }
    read_interval(file, metadata.len(), range).map_err(StorageError::IOError)
}

fn read_interval(
    mut file: impl Read + Seek,
    size: u64,
    range: FileRange,
) -> std::io::Result<ContentRead> {
    let span = range.within(size);
    let mut bytes = Vec::new();
    if !span.is_empty() {
        file.seek(SeekFrom::Start(span.start))?;
        file.take(span.end - span.start).read_to_end(&mut bytes)?;
    }
    Ok(ContentRead { bytes, size })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Result};

    #[test]
    fn a_range_reads_only_its_source_bytes() {
        struct Source {
            position: Cursor<[u8; 128]>,
            bytes_read: usize,
        }
        impl Read for Source {
            fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
                let count = self.position.read(buf)?;
                self.bytes_read += count;
                Ok(count)
            }
        }
        impl Seek for Source {
            fn seek(&mut self, from: SeekFrom) -> Result<u64> {
                self.position.seek(from)
            }
        }
        let mut source = Source {
            position: Cursor::new([7; 128]),
            bytes_read: 0,
        };
        for (offset, length, expected) in [
            (100, Some(1), 1),
            (126, None, 2),
            (2, Some(0), 0),
            (u64::MAX, Some(u64::MAX), 0),
        ] {
            let before = source.bytes_read;
            let read = read_interval(&mut source, 128, FileRange { offset, length }).unwrap();
            assert_eq!(read.bytes, vec![7; expected]);
            assert_eq!(read.size, 128);
            assert_eq!(source.bytes_read - before, expected);
        }
    }
}
