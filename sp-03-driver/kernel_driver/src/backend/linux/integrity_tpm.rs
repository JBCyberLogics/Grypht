use std::ffi::CString;
use std::path::Path;
use tracing::info;

pub struct TpmIntegrity;

const TPM2_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_CC_PCR_EXTEND: u32 = 0x00000182;

impl TpmIntegrity {
    pub fn extend_pcr(hash: &[u8; 48], pcr_index: u32) -> Result<(), String> {
        if !Path::new("/dev/tpm0").exists() && !Path::new("/dev/tpmrm0").exists() {
            return Err("No TPM device found".into());
        }

        let dev_path = if Path::new("/dev/tpmrm0").exists() {
            CString::new("/dev/tpmrm0").unwrap()
        } else {
            CString::new("/dev/tpm0").unwrap()
        };

        let fd = unsafe {
            libc::open(
                dev_path.as_ptr(),
                libc::O_RDWR,
            )
        };
        if fd < 0 {
            return Err(format!("Failed to open TPM device: {}", std::io::Error::last_os_error()));
        }

        let cmd = build_pcr_extend_cmd(pcr_index, hash);
        let written = unsafe {
            libc::write(
                fd,
                cmd.as_ptr() as *const libc::c_void,
                cmd.len(),
            )
        };
        if written < 0 {
            unsafe { libc::close(fd); }
            return Err(format!("TPM write failed: {}", std::io::Error::last_os_error()));
        }

        let mut resp = vec![0u8; 4096];
        let read = unsafe {
            libc::read(
                fd,
                resp.as_mut_ptr() as *mut libc::c_void,
                resp.len(),
            )
        };
        unsafe { libc::close(fd); }

        if read < 6 {
            return Err("TPM response too short".into());
        }

        let resp_code = u32::from_be_bytes([resp[resp.len() - 4], resp[resp.len() - 3], resp[resp.len() - 2], resp[resp.len() - 1]]);

        if resp_code != 0 {
            return Err(format!("TPM error code: 0x{:08x}", resp_code));
        }

        info!("TPM PCR {} extended successfully", pcr_index);
        Ok(())
    }

    pub fn is_available() -> bool {
        Path::new("/dev/tpm0").exists() || Path::new("/dev/tpmrm0").exists()
    }
}

fn build_pcr_extend_cmd(pcr_index: u32, hash: &[u8; 48]) -> Vec<u8> {
    let total_len = 10 + 4 + 2 + 34;
    let mut cmd = Vec::with_capacity(total_len);

    cmd.extend_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&(total_len as u32).to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_PCR_EXTEND.to_be_bytes());
    cmd.extend_from_slice(&pcr_index.to_be_bytes());
    cmd.push(0); // auth_handle
    cmd.push(0); // auth_handle
    cmd.push(0); // auth_handle
    cmd.push(0); // auth_handle
    cmd.push(0x00); // session_handle (null)
    cmd.push(0x00);
    cmd.push(0x00);
    cmd.push(0x00);
    cmd.push(0x00); // auth_size
    cmd.push(0x00); // auth_size
    cmd.push(0x00); // auth_size
    cmd.push(0x00); // auth_size
    cmd.push(0x01); // digest count

    let mut digest = vec![0x03u8; 34];
    digest[0] = 0x03; // SHA-384 hash alg
    digest[1] = 0x00; // bits
    digest[2] = 48; // hash size
    digest[3..51].copy_from_slice(hash);

    cmd.extend_from_slice(&digest);
    cmd
}
