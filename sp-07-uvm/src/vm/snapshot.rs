use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::UvmError;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[allow(dead_code)]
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir() -> PathBuf {
        std::env::temp_dir().join(format!("grypht_test_snap_{}", std::process::id()))
    }

    #[test]
    fn test_create_snapshot() {
        let dir = test_dir();
        let manager = SnapshotManager::new(&dir);
        let vm_id = Uuid::new_v4();
        let snap_id = manager.create_snapshot(vm_id, Some("test-snap")).unwrap();
        let snap_dir = dir.join(vm_id.to_string()).join(snap_id.0.to_string());
        assert!(snap_dir.exists());
        assert!(snap_dir.join("snapshot.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_create_snapshot_without_label() {
        let dir = test_dir();
        let manager = SnapshotManager::new(&dir);
        let vm_id = Uuid::new_v4();
        let snap_id = manager.create_snapshot(vm_id, None).unwrap();
        let snap_dir = dir.join(vm_id.to_string()).join(snap_id.0.to_string());
        assert!(snap_dir.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_restore_snapshot_not_found() {
        let dir = test_dir();
        let manager = SnapshotManager::new(&dir);
        let vm_id = Uuid::new_v4();
        let snap_id = SnapshotId(Uuid::new_v4());
        let result = manager.restore(vm_id, snap_id);
        assert!(result.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_restore_snapshot_success() {
        let dir = test_dir();
        let manager = SnapshotManager::new(&dir);
        let vm_id = Uuid::new_v4();
        let snap_id = manager.create_snapshot(vm_id, Some("restore-test")).unwrap();
        let result = manager.restore(vm_id, snap_id);
        assert!(result.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_delete_snapshot() {
        let dir = test_dir();
        let manager = SnapshotManager::new(&dir);
        let vm_id = Uuid::new_v4();
        let snap_id = manager.create_snapshot(vm_id, Some("delete-me")).unwrap();
        let snap_dir = dir.join(vm_id.to_string()).join(snap_id.0.to_string());
        assert!(snap_dir.exists());
        manager.delete_snapshot(snap_id).unwrap();
        assert!(!snap_dir.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_list_snapshots() {
        let dir = test_dir();
        let manager = SnapshotManager::new(&dir);
        let vm_id = Uuid::new_v4();
        let _s1 = manager.create_snapshot(vm_id, Some("first")).unwrap();
        let _s2 = manager.create_snapshot(vm_id, Some("second")).unwrap();
        let snapshots = manager.list_snapshots(vm_id);
        assert_eq!(snapshots.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_list_snapshots_none() {
        let dir = test_dir();
        let manager = SnapshotManager::new(&dir);
        let vm_id = Uuid::new_v4();
        let snapshots = manager.list_snapshots(vm_id);
        assert!(snapshots.is_empty());
    }

    #[test]
    fn test_snapshot_info_struct() {
        let id = SnapshotId(Uuid::new_v4());
        let vm_id = Uuid::new_v4();
        let info = SnapshotInfo {
            id,
            vm_id,
            created_at: 1234567890,
            size_bytes: 4096,
            label: "test".into(),
        };
        assert_eq!(info.label, "test");
        assert_eq!(info.size_bytes, 4096);
        assert_eq!(info.vm_id, vm_id);
        assert_eq!(info.id, id);
    }

    #[test]
    fn test_snapshot_id_partial_eq() {
        let id1 = SnapshotId(Uuid::nil());
        let id2 = SnapshotId(Uuid::nil());
        assert_eq!(id1, id2);
    }
}
