//! Propagate the caller's remaining gRPC time budget across a forwarding hop.
use std::time::Duration;
use tonic::Status;

pub(crate) fn request_timeout(
    metadata: &tonic::metadata::MetadataMap,
) -> Result<Option<Duration>, Status> {
    let Some(value) = metadata.get("grpc-timeout") else {
        return Ok(None);
    };
    let invalid = || Status::invalid_argument("invalid gRPC request timeout");
    let text = value.to_str().map_err(|_| invalid())?;
    let Some((&unit, digits)) = text.as_bytes().split_last() else {
        return Err(invalid());
    };
    if digits.is_empty() || digits.len() > 8 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(invalid());
    }
    let value: u64 = text[..digits.len()].parse().map_err(|_| invalid())?;
    let duration = match unit {
        b'H' => Duration::from_secs(value * 3600),
        b'M' => Duration::from_secs(value * 60),
        b'S' => Duration::from_secs(value),
        b'm' => Duration::from_millis(value),
        b'u' => Duration::from_micros(value),
        b'n' => Duration::from_nanos(value),
        _ => return Err(invalid()),
    };
    Ok(Some(duration))
}

pub(crate) fn remaining_timeout(budget: Duration, elapsed: Duration) -> Result<Duration, Status> {
    budget
        .checked_sub(elapsed)
        .filter(|value| !value.is_zero())
        .ok_or_else(|| Status::deadline_exceeded("request timed out before runtime forwarding"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_timeout_uses_the_remaining_grpc_budget() {
        for (wire, duration) in [
            ("1H", Duration::from_secs(3600)),
            ("1M", Duration::from_secs(60)),
            ("1S", Duration::from_secs(1)),
            ("1m", Duration::from_millis(1)),
            ("1u", Duration::from_micros(1)),
            ("1n", Duration::from_nanos(1)),
        ] {
            let mut metadata = tonic::metadata::MetadataMap::new();
            metadata.insert("grpc-timeout", wire.parse().unwrap());
            assert_eq!(request_timeout(&metadata).unwrap(), Some(duration));
        }
        assert_eq!(
            remaining_timeout(Duration::from_secs(5), Duration::from_secs(3)).unwrap(),
            Duration::from_secs(2)
        );
        assert_eq!(
            remaining_timeout(Duration::from_secs(5), Duration::from_secs(5))
                .unwrap_err()
                .code(),
            tonic::Code::DeadlineExceeded
        );
        assert_eq!(
            remaining_timeout(Duration::from_secs(5), Duration::from_secs(6))
                .unwrap_err()
                .code(),
            tonic::Code::DeadlineExceeded
        );
        for wire in ["", "123456789S", "-1S", "1.0S", "S", "1s"] {
            let mut metadata = tonic::metadata::MetadataMap::new();
            metadata.insert("grpc-timeout", wire.parse().unwrap());
            assert_eq!(
                request_timeout(&metadata).unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
        }
    }
}
