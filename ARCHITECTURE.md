# Grypht Cognitive Security — Architecture

## Overview

Grypht is a multi-crate Rust workspace implementing a daemonless IPC security platform with
hardware-adaptive self-defense. The root `Cargo.toml` contains 12 crate directories across 14
workspace members.

```
Phases 1-3 (Completed)
  SP-01  grapht            HAL + Capability Map probe
  SP-02  grypht_bus        Daemonless IPC bus
  SP-03  kernel_driver     Kernel-mode interception driver
  SP-03  user_agent        User-space companion agent
  SP-04  static_ai         Static ML-based file analysis
  SP-05  esca              EM side-channel analysis engine
  SP-06  behavioral        Behavioral anomaly detector
  SP-07  uvm               Micro-VM manager (sandbox execution)
  SP-08  orchestrator      Bayesian fusion + verdict + containment
  SP-09  threat_hunter     Autonomous threat hunting
  SP-10  predictive_gan    GAN-based predictive engine

Phase 4 (Scaffolded)
  SP-11  mutation_engine   Autonomous code mutation (endpoint 9)
  SP-12  deception_mesh    Canary/deception deployment (endpoint 10)

Phase 5-6 (Planned)
  SP-13  dashboard         UI dashboard
  SP-14  cli_controller    Command-line interface
  SP-15  installer_updater Self-update mechanism
```

## Crate Map

| Path | Crate | Type | Role |
|---|---|---|---|
| `sp-01-hal` | `grapht` | lib+bin | Hardware probe → CapabilityMap |
| `sp-02-bus` | `grypht_bus` | lib | Unix-socket IPC message bus |
| `sp-03-driver/kernel_driver` | `kernel_driver` | lib | File/process/breakpoint events |
| `sp-03-driver/user_agent` | `grypht_user_agent` | bin | User-space bus client |
| `sp-04-static-ai` | `static_ai` | lib+bin | Static ML analysis |
| `sp-05-esca` | `grypht_esca` | lib+bin | EM side-channel detector |
| `sp-06-behavioral` | `behavioral` | lib+bin | Behavioral anomaly detection |
| `sp-07-uvm` | `uvm` | lib | Micro-VM pool + sandbox |
| `sp-08-orchestrator` | `orchestrator` | lib | Event fusion + verdict + containment |
| `sp-09-10-hunter-gan` | `hunter_gan` | lib+bin | Threat hunting + GAN |
| `sp-11-12-defense` | `grypht_defense` | lib+bin | Code mutation + deception mesh |

## The IPC Bus (SP-02)

All components communicate through a **daemonless** bus embedded in each process.
`BusCore::initialize()` pre-registers 13 endpoints:

| ID | Name | Component |
|---|---|---|
| 1 | `kernel_driver` | SP-03 |
| 2 | `static_ai_engine` | SP-04 |
| 3 | `esca_engine` | SP-05 |
| 4 | `behavioral_engine` | SP-06 |
| 5 | `uvm_manager` | SP-07 |
| 6 | `orchestrator` | SP-08 |
| 7 | `threat_hunter` | SP-09 |
| 8 | `predictive_engine` | SP-10 |
| 9 | `mutation_engine` | SP-11 |
| 10 | `deception_mesh` | SP-12 |
| 11 | `dashboard` | SP-13 |
| 12 | `cli_controller` | SP-14 |
| 13 | `installer_updater` | SP-15 |

Messages are bincode-serialized `Message` frames with type, sender, recipient,
payload, and signature. Remote processes connect via `PlatformIpc` Unix socket
(handshake: empty `Command` message announcing endpoint ID). The bus does not
interpret payloads — it is a pure conduit.

## Capability-Driven Configuration

Every crate derives config from `grapht::CapabilityMap`:

```
grapht::probe_all()
  └── CapabilityMap
        ├── BusConfig             (SP-02)
        ├── UvmConfig             (SP-07)
        ├── OrchestratorConfig    (SP-08)
        ├── DefenseConfig         (SP-04, SP-11/12)
        │     ├── MutationConfig   (coverage %, interval, excluded paths)
        │     └── DeceptionConfig  (canary count, credentials, kerberos, traps)
        └── StaticAiConfig        (SP-04)
```

Security level, RAM, storage tier, power profile, and CPU features cascade into
operational parameters.

## Data Flow

### Threat Detection Pipeline

```
kernel_driver (EP=1) → orchestrator → static_ai (EP=2)
                                        → esca (EP=3)
                                        → behavioral (EP=4)
                 → BayesianFusion → VerdictEngine → ContainmentDispatcher
```

### Code Mutation (SP-11)

```
mutation_engine (EP=9)
  ├── BinaryDisassembler (capstone)
  ├── CodeMutator (keystone)
  ├── EquivalenceVerifier → uvm_manager (EP=5) sandbox
  └── AtomicDeployer (rollback on failure)

  Reads: CapabilityMap, FileEvent (EP=1), orchestrator commands (EP=6)
```

### Deception Mesh (SP-12)

```
deception_mesh (EP=10)
  ├── DecoyFactory
  ├── CanaryDeployer → kernel_driver (EP=1) breakpoint registration
  ├── CredentialInjector
  ├── KerberosTgtGenerator
  ├── RegistryDeployer
  ├── TemporalTrap
  ├── RotationScheduler
  └── CounterExploitation

  Reads: CapabilityMap, orchestrator commands (EP=6)
```

Canary access → hardware breakpoint → BreakpointEvent → immediate Critical
verdict (bypasses fusion).

## Build

```bash
cargo build --workspace       # All crates
cargo build -p grypht_defense # Phase 4 only
cargo test  --workspace       # All tests
cargo clippy --workspace      # Lint
cargo fmt --all               # Format
```

## Bus Socket

Set `GRYPHT_BUS_SOCKET` env var to the Unix socket path, or the bus defaults to
`/tmp/grypht_bus_{node_identity}.sock`. The defense daemon reads
`/var/lib/grypht/capability_map.json` → `capability_map.json` (CWD) →
`grapht::probe_all()` fallback.
