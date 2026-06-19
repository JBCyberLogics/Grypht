use thiserror::Error;

#[derive(Debug, Error)]
pub enum MutationError {
    #[error("Disassembly failed: {0}")]
    DisassemblyFailed(String),

    #[error("Assembly failed: {0}")]
    AssemblyFailed(String),

    #[error("Equivalence verification failed: {0}")]
    EquivalenceFailed(String),

    #[error("Atomic replace failed: {0}")]
    AtomicReplaceFailed(String),

    #[error("Rollback failed: {0}")]
    RollbackFailed(String),

    #[error("Idle timeout")]
    IdleTimeout,

    #[error("File locked: {0}")]
    FileLocked(String),

    #[error("Binary too large: {0}")]
    BinaryTooLarge(u64),

    #[error("Bus error: {0}")]
    BusError(String),

    #[error("Configuration invalid: {0}")]
    ConfigInvalid(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mutation_error_display() {
        let err = MutationError::EquivalenceFailed("test".into());
        assert!(err.to_string().contains("test"));
        assert!(err.to_string().contains("Equivalence"));

        let err = MutationError::AtomicReplaceFailed("write failed".into());
        assert!(err.to_string().contains("write failed"));

        let err = MutationError::BinaryTooLarge(999);
        assert!(err.to_string().contains("999"));

        let err = MutationError::IdleTimeout;
        assert_eq!(err.to_string(), "Idle timeout");
    }
}
