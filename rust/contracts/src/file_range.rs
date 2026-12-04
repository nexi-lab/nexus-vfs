use std::ops::Range;

/// A regular-file byte interval. An omitted length reads to EOF.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct FileRange {
    pub offset: u64,
    pub length: Option<u64>,
}

impl FileRange {
    pub const WHOLE: Self = Self {
        offset: 0,
        length: None,
    };

    pub fn within(self, size: u64) -> Range<u64> {
        let start = self.offset.min(size);
        let end = self
            .length
            .map_or(size, |len| start.saturating_add(len).min(size));
        start..end
    }

    pub fn select(self, bytes: Vec<u8>) -> Vec<u8> {
        let size = bytes.len() as u64;
        let span = self.within(size);
        if span == (0..size) {
            return bytes;
        }
        bytes[span.start as usize..span.end as usize].to_vec()
    }
}
