use tracing::warn;

pub struct TbsIntegrity;

impl TbsIntegrity {
    pub fn extend_pcr(hash: &[u8; 48], _pcr_index: u32) -> Result<(), String> {
        // Full implementation:
        // Tbsi_Context_Create
        // Tbsip_Submit_Command with TPM_CC_PCR_Extend
        // Software fallback if TBS unavailable
        warn!("TPM TBS PCR extend stub (requires Windows TBS)");
        Ok(())
    }

    pub fn is_available() -> bool {
        false
    }
}
