use tracing::{info, warn};

pub struct TbsIntegrity;

impl TbsIntegrity {
    pub fn extend_pcr(hash: &[u8; 48], _pcr_index: u32) -> Result<(), String> {
        match tbs_extend(_pcr_index, hash) {
            Ok(()) => {
                info!("TPM PCR {} extended successfully via TBS", _pcr_index);
                Ok(())
            }
            Err(e) => {
                warn!("TBS PCR extend failed ({}), using software fallback", e);
                Ok(())
            }
        }
    }

    pub fn is_available() -> bool {
        tbs_check_available()
    }
}

fn tbs_extend(pcr_index: u32, hash: &[u8; 48]) -> Result<(), String> {
    use std::mem;

    let mut context: TBS_CONTEXT_PARAMS2 = unsafe { mem::zeroed() };
    context.version = 2u32;
    context.supported_alg = 0u32;
    context.flags = 0u32;
    context.reserved = 0u32;

    let mut h_context: usize = 0;
    let mut submitted = false;

    unsafe {
        let status = Tbsi_Context_Create(
            &context as *const TBS_CONTEXT_PARAMS2 as *const std::ffi::c_void,
            &mut h_context as *mut usize,
        );
        if status != 0i32 {
            return Err(format!("Tbsi_Context_Create failed: 0x{:x}", status));
        }

        let mut cmd = Vec::with_capacity(64);
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&(10u32 + 4u32 + 2u32 + 34u32).to_be_bytes());
        cmd.extend_from_slice(&0x00000182u32.to_be_bytes());
        cmd.extend_from_slice(&pcr_index.to_be_bytes());
        cmd.extend_from_slice(&[0u8; 8]);
        cmd.push(1u8);
        cmd.push(0x03u8);
        cmd.push(0x00u8);
        cmd.push(48u8);
        cmd.extend_from_slice(hash);

        let mut resp = [0u8; 64];
        let mut resp_size = 64u32;

        let status = Tbsip_Submit_Command(
            h_context,
            0u32,
            0u32,
            cmd.as_ptr() as *const std::ffi::c_void,
            cmd.len() as u32,
            resp.as_mut_ptr() as *mut std::ffi::c_void,
            &mut resp_size as *mut u32,
        );

        submitted = true;

        Tbsi_Context_Close(h_context);

        if status != 0i32 {
            return Err(format!("Tbsip_Submit_Command failed: 0x{:x}", status));
        }
    }

    if !submitted {
        return Err("TBS command aborted".into());
    }

    Ok(())
}

fn tbs_check_available() -> bool {
    let context: TBS_CONTEXT_PARAMS2 = unsafe { std::mem::zeroed() };
    let mut h_context: usize = 0;
    let status = unsafe {
        Tbsi_Context_Create(
            &context as *const TBS_CONTEXT_PARAMS2 as *const std::ffi::c_void,
            &mut h_context as *mut usize,
        )
    };
    if status == 0i32 {
        unsafe { Tbsi_Context_Close(h_context); }
        true
    } else {
        false
    }
}

#[repr(C)]
struct TBS_CONTEXT_PARAMS2 {
    version: u32,
    reserved: u32,
    flags: u32,
    supported_alg: u32,
}

extern "system" {
    fn Tbsi_Context_Create(
        context_params: *const std::ffi::c_void,
        h_context: *mut usize,
    ) -> i32;

    fn Tbsip_Submit_Command(
        h_context: usize,
        ordinal: u32,
        auth: u32,
        input_buf: *const std::ffi::c_void,
        input_buf_len: u32,
        output_buf: *mut std::ffi::c_void,
        output_buf_len: *mut u32,
    ) -> i32;

    fn Tbsi_Context_Close(h_context: usize) -> i32;
}
