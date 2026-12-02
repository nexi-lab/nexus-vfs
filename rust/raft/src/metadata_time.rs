use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub(crate) fn parse_timestamp_ms(text: &str) -> Option<i64> {
    let stamp = OffsetDateTime::parse(text, &Rfc3339).ok()?;
    i64::try_from(stamp.unix_timestamp_nanos().div_euclid(1_000_000)).ok()
}

pub(crate) fn format_timestamp_ms(value: Option<i64>) -> Result<String, time::Error> {
    let Some(ms) = value else {
        return Ok(String::new());
    };
    let stamp = OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)?;
    Ok(stamp.format(&Rfc3339)?)
}
