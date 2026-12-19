//! Raft import pages bind each offset and its contents to the rest of the file.
use crate::raft::file_versions::{ImportPage, PAGE};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
};

pub(super) struct BackupPages {
    file: File,
    pub(super) size: u64,
    pub(super) root: [u8; 32],
    offset: u64,
    expected: [u8; 32],
    suffixes: Vec<[u8; 32]>,
}

impl BackupPages {
    pub(super) fn open(mut file: File) -> io::Result<Self> {
        let info = file.metadata()?;
        if !info.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "backup source must be a regular file",
            ));
        }
        let size = info.len();
        let mut root = [0; 32];
        let mut suffixes = Vec::new();
        let mut buffer = vec![0; size.min(PAGE as u64) as usize];
        for index in (0..size.div_ceil(PAGE as u64).max(1)).rev() {
            let offset = index * PAGE as u64;
            let page = &mut buffer[..(size - offset).min(PAGE as u64) as usize];
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(page)?;
            suffixes.push(root);
            root = ImportPage::commitment(offset, &root, page);
        }
        file.rewind()?;
        Ok(Self {
            file,
            size,
            root,
            offset: 0,
            expected: root,
            suffixes,
        })
    }

    /// Recheck each page against its suffix before exposing it to the importer.
    pub(super) fn read_next(&mut self, bytes: &mut Vec<u8>) -> io::Result<Option<(u64, [u8; 32])>> {
        let Some(next) = self.suffixes.pop() else {
            return Ok(None);
        };
        let offset = self.offset;
        bytes.resize((self.size - offset).min(PAGE as u64) as usize, 0);
        self.file.read_exact(bytes)?;
        if ImportPage::commitment(offset, &next, bytes) != self.expected
            || (self.suffixes.is_empty() && self.file.read(&mut [0])? != 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup body changed while reading its pages",
            ));
        }
        self.expected = next;
        self.offset += bytes.len() as u64;
        Ok(Some((offset, next)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn changed_suffix_is_refused_before_it_can_be_submitted() {
        let mut original = tempfile::NamedTempFile::new().unwrap();
        original.write_all(&vec![1; PAGE + 3]).unwrap();
        let mut pages = BackupPages::open(original.reopen().unwrap()).unwrap();
        let mut bytes = Vec::new();
        assert_eq!(pages.read_next(&mut bytes).unwrap().unwrap().0, 0);
        original.seek(SeekFrom::Start(PAGE as u64)).unwrap();
        original.write_all(&[2]).unwrap();
        assert_eq!(
            pages.read_next(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn growth_after_sizing_an_empty_file_refuses_its_final_page() {
        let mut original = tempfile::NamedTempFile::new().unwrap();
        let mut pages = BackupPages::open(original.reopen().unwrap()).unwrap();
        original.write_all(&[1]).unwrap();
        assert_eq!(
            pages.read_next(&mut Vec::new()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
