pub mod backend;
pub mod bus_client;
pub mod config;
pub mod error;
pub mod execution;
pub mod vm;

pub use bus_client::UvmBusClient;
pub use config::UvmConfig;
pub use error::UvmError;
pub use execution::ExecutionManager;
pub use vm::sandbox::ExecutionResult;
pub use vm::VmPool;

#[cfg(target_os = "linux")]
pub use backend::uvm_core::UvmCore;
#[cfg(target_os = "linux")]
pub use backend::memory_manager::MemoryManager;
