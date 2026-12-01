use contracts::RpcErrorCode;

#[test]
fn released_vfs_error_codes_round_trip() {
    use RpcErrorCode::*;
    for (wire, code) in [
        (-32004, InvalidPath),
        (-32003, PermissionError),
        (-32018, AccessDenied),
        (-32007, FileNotFound),
        (-32005, ValidationError),
        (-32006, Conflict),
        (-32019, OffsetOutOfRange),
        (-32020, OutcomeUnknown),
        (-32021, NotCommitted),
        (-32603, InternalError),
    ] {
        assert_eq!(code as i64, wire);
        assert_eq!(RpcErrorCode::from_wire(wire), Some(code));
    }
    for value in [0, -32022, i64::MIN, i64::MAX] {
        assert_eq!(RpcErrorCode::from_wire(value), None);
    }
}
