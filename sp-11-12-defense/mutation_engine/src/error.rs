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

    #[error("uVM unavailable")]
    UvmUnavailable,

    #[error("Bus error: {0}")]
    BusError(String),

    #[error("Configuration invalid: {0}")]
    ConfigInvalid(String),
}
