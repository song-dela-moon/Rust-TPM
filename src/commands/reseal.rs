use super::seal::seal_key_with_policy;
use super::tpm::TpmManager;
use super::utils::{count_block_devices, PcrPolicy};
use anyhow::{anyhow, Result};

pub fn reseal() -> Result<()> {
    let mut tpm = TpmManager::new()?;
    let object_handle = tpm.get_persistent_handle()?;

    // Try strong policy first
    let auth_session = tpm.start_policy_session_with_pcr(PcrPolicy::Strong)?;
    if tpm
        .context()
        .execute_with_session(Some(auth_session), |ctx| ctx.unseal(object_handle))
        .is_ok()
    {
        println!("The encryption key is already sealed with a strong policy.");
        return Ok(());
    }

    // Try weak policy
    let auth_session = tpm.start_policy_session_with_pcr(PcrPolicy::Weak)?;
    let data = if let Ok(data) = tpm
        .context()
        .execute_with_session(Some(auth_session), |ctx| ctx.unseal(object_handle))
    {
        data
    } else {
        println!("Encryption key seems to be missing.");
        return Err(anyhow!(
            "Failed to unseal the key with both strong and weak policies"
        ));
    };

    println!("The encryption key is sealed with a weak policy.");
    println!("Try reseal the encryption key with a strong policy.");

    drop(tpm);

    // Don't seal the encryption key if there are more than one block device.
    // If there are more than one block device,
    // it's highly likely for GRUB bootloader to change device name of the root storage device
    // which leads to invalid TPM PCR8 and PCR9.
    // For example, when USB storage is connected, a root storage device,
    // previously hd0, can become hd1 and GRUB command can vary because of that.
    let device_count = count_block_devices();
    if device_count > 1 {
        println!("Detected multiple block devices; skipping resealing.");
        return Ok(());
    }

    seal_key_with_policy(data.value(), PcrPolicy::Strong)
        .map_err(|e| anyhow!("Failed to reseal the key: {}", e))?;

    Ok(())
}
