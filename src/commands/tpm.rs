use anyhow::Result;
use tss_esapi::{
    handles::{ObjectHandle, PersistentTpmHandle, TpmHandle},
    interface_types::session_handles::AuthSession,
    tcti_ldr::TctiNameConf,
    Context,
};

use super::utils::{calculate_pcr_hash, start_policy_session, PcrPolicy};

/// First available persistent handle in endorsement hierarchy (0x81018000)
pub const PERSISTENT_KEY_HANDLE: u32 = 0x81018000;

pub struct TpmManager {
    context: Context,
}

impl TpmManager {
    pub fn new() -> Result<Self> {
        let context = Context::new(TctiNameConf::Device(Default::default()))?;
        Ok(Self { context })
    }

    pub fn context(&mut self) -> &mut Context {
        &mut self.context
    }

    pub fn start_policy_session_with_pcr(&mut self, policy: PcrPolicy) -> Result<AuthSession> {
        let policy_session = start_policy_session(&mut self.context)?;
        let auth_session = AuthSession::from(policy_session);

        let pcr_selection_list = policy.create_pcr_selection()?;
        let (_update_counter, read_pcr_list, digest_list) =
            self.context.pcr_read(pcr_selection_list)?;
        let pcr_digest = calculate_pcr_hash(digest_list.value())?;

        self.context
            .policy_pcr(policy_session, pcr_digest, read_pcr_list)?;

        Ok(auth_session)
    }

    pub fn get_persistent_handle(&mut self) -> Result<ObjectHandle> {
        let persistent_handle = PersistentTpmHandle::new(PERSISTENT_KEY_HANDLE)?;
        let tpm_handle = TpmHandle::Persistent(persistent_handle);
        let object_handle = self.context.tr_from_tpm_public(tpm_handle)?;
        Ok(object_handle)
    }
}
