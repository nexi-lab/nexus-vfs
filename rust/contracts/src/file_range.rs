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
}
