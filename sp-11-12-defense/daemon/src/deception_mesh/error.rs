use thiserror::Error;

#[derive(Debug, Error)]
pub enum DeceptionError {
    #[error("Deployment failed: {0}")]
    DeploymentFailed(String),

    #[error("Credential injection failed: {0}")]
    CredentialInjectionFailed(String),

    #[error("Breakpoint registration failed: {0}")]
    BreakpointRegistrationFailed(String),

    #[error("Rotation failed: {0}")]
    RotationFailed(String),

    #[error("Counter-exploitation failed: {0}")]
    CounterExploitationFailed(String),

    #[error("Temporal trap failed: {0}")]
    TemporalTrapFailed(String),

    #[error("Removable media not found")]
    RemovableMediaNotFound,

    #[error("Insufficient permissions: {0}")]
    InsufficientPermissions(String),

    #[error("Bus error: {0}")]
    BusError(String),

    #[error("Configuration invalid: {0}")]
    ConfigInvalid(String),
}
