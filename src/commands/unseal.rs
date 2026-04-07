use super::tpm::TpmManager;
use super::utils::PcrPolicy;
use anyhow::Result;
use std::io::Write;

pub fn unseal() -> Result<()> {
    let mut tpm = TpmManager::new()?;
    let object_handle = tpm.get_persistent_handle()?;

    let auth_session = tpm.start_policy_session_with_pcr(PcrPolicy::Strong)?;
    if let Ok(data) = tpm
        .context()
        .execute_with_session(Some(auth_session), |ctx| ctx.unseal(object_handle))
    {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(data.value())?;
        return Ok(());
    }

    let auth_session = tpm.start_policy_session_with_pcr(PcrPolicy::Weak)?;
    if let Ok(data) = tpm
        .context()
        .execute_with_session(Some(auth_session), |ctx| ctx.unseal(object_handle))
    {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(data.value())?;
        return Ok(());
    }

    println!("default_passphrase");
    Ok(())
}
