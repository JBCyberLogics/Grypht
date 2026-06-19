use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::UvmError;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct SnapshotId(pub Uuid);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub id: SnapshotId,
    pub vm_id: Uuid,
    pub created_at: u64,
    pub size_bytes: u64,
    pub label: String,
}

pub struct SnapshotManager {
    snapshot_dir: PathBuf,
}

impl SnapshotManager {
    pub fn new(snapshot_dir: &Path) -> Self {
        SnapshotManager {
            snapshot_dir: snapshot_dir.to_path_buf(),
        }
    }

    pub fn create_snapshot(
        &self,
        vm_id: Uuid,
        label: Option<&str>,
    ) -> Result<SnapshotId, UvmError> {
        let id = SnapshotId(Uuid::new_v4());
        let vm_dir = self.snapshot_dir.join(vm_id.to_string());
        let snap_dir = vm_dir.join(id.0.to_string());

        fs::create_dir_all(&snap_dir)
            .map_err(|e| UvmError::SnapshotFailed(format!("create dir: {}", e)))?;

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let info = SnapshotInfo {
            id,
            vm_id,
            created_at,
            size_bytes: 0,
            label: label.unwrap_or("").to_string(),
        };

        let info_path = snap_dir.join("snapshot.json");
        let info_bytes = serde_json::to_vec(&info)
            .map_err(|e| UvmError::SnapshotFailed(format!("serialize: {}", e)))?;
        fs::write(&info_path, &info_bytes)
            .map_err(|e| UvmError::SnapshotFailed(format!("write info: {}", e)))?;

        Ok(id)
    }

    pub fn restore(&self, vm_id: Uuid, snapshot_id: SnapshotId) -> Result<(), UvmError> {
        let snap_dir = self
            .snapshot_dir
            .join(vm_id.to_string())
            .join(snapshot_id.0.to_string());

        if !snap_dir.exists() {
            return Err(UvmError::RestoreFailed("snapshot not found".into()));
        }

        let info_path = snap_dir.join("snapshot.json");
        if !info_path.exists() {
            return Err(UvmError::RestoreFailed(
                "snapshot metadata not found".into(),
            ));
        }

        Ok(())
    }

    pub fn delete_snapshot(&self, id: SnapshotId) -> Result<(), UvmError> {
        for entry in fs::read_dir(&self.snapshot_dir)
            .map_err(|e| UvmError::SnapshotFailed(format!("read snapshot dir: {}", e)))?
        {
            let entry =
                entry.map_err(|e| UvmError::SnapshotFailed(format!("read entry: {}", e)))?;
            let snap_path = entry.path().join(id.0.to_string());
            if snap_path.exists() {
                fs::remove_dir_all(&snap_path)
                    .map_err(|e| UvmError::SnapshotFailed(format!("delete: {}", e)))?;
                return Ok(());
            }
        }
        Ok(())
    }

    pub fn list_snapshots(&self, vm_id: Uuid) -> Vec<SnapshotInfo> {
        let vm_dir = self.snapshot_dir.join(vm_id.to_string());
        let mut snapshots = Vec::new();

        let entries = match fs::read_dir(&vm_dir) {
            Ok(e) => e,
            Err(_) => return snapshots,
        };

        for entry in entries.flatten() {
            let info_path = entry.path().join("snapshot.json");
            if let Ok(bytes) = fs::read(&info_path) {
                if let Ok(info) = serde_json::from_slice::<SnapshotInfo>(&bytes) {
                    snapshots.push(info);
                }
            }
        }

        snapshots
    }
}
