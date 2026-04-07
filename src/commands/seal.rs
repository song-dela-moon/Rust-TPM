use anyhow::Result;
use std::fs::File;
use std::io::Read;
use tss_esapi::{
    attributes::ObjectAttributesBuilder,
    handles::PersistentTpmHandle,
    interface_types::{
        algorithm::{HashingAlgorithm, PublicAlgorithm},
        dynamic_handles::Persistent,
        resource_handles::Provision,
        session_handles::{AuthSession, PolicySession},
    },
    structures::{
        Digest as TssDigest, KeyedHashScheme, PublicBuilder, PublicKeyedHashParameters,
        SensitiveData,
    },
};

use super::tpm::TpmManager;
use super::utils::{create_primary, PcrPolicy};

pub fn seal(weak: bool, key_file: String) -> Result<()> {
    let mut file = File::open(&key_file)?;
    let mut key_buffer = Vec::new();
    file.read_to_end(&mut key_buffer)?;

    if weak {
        seal_key_with_policy(&key_buffer, PcrPolicy::Weak)?;
    } else {
        seal_key_with_policy(&key_buffer, PcrPolicy::Strong)?;
    }

    Ok(())
}

pub fn seal_key_with_policy(key_buffer: &[u8], policy: PcrPolicy) -> Result<()> {
    let mut tpm = TpmManager::new()?;
    let primary = create_primary(tpm.context())?;

    let auth_session = tpm.start_policy_session_with_pcr(policy)?;
    let policy_session = PolicySession::try_from(auth_session)?;
    let policy_digest = tpm.context().policy_get_digest(policy_session)?;
    let sensitive_data = SensitiveData::try_from(key_buffer)?;

    // TPM-Rev-2.0-Part-1-Architecture-01.16; Page 165; 25.2
    let object_attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_st_clear(false)
        .with_user_with_auth(true)
        .build()?;

    // Use the same default attributes and parameters as tpm2-tools.
    let key_pub = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(object_attributes)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(TssDigest::default())
        .with_auth_policy(policy_digest)
        .build()?;

    let (enc_private, public) = tpm.context().execute_with_nullauth_session(|ctx| {
        ctx.create(
            primary.key_handle,
            key_pub,
            None,
            Some(sensitive_data),
            None,
            None,
        )
        .map(|key| (key.out_private, key.out_public))
    })?;

    let sealed_data_object = tpm
        .context()
        .execute_with_nullauth_session(|ctx| ctx.load(primary.key_handle, enc_private, public))?;

    let persistent_tpm_handle = PersistentTpmHandle::new(super::tpm::PERSISTENT_KEY_HANDLE)?;
    let persistent = Persistent::Persistent(persistent_tpm_handle);

    // TPM-Rev-2.0-Part-1-Architecture-01.16; Page 215; 37.3
    if let Ok(existing_handle) = tpm.get_persistent_handle() {
        tpm.context()
            .execute_with_session(Some(AuthSession::Password), |ctx| {
                ctx.evict_control(Provision::Owner, existing_handle, persistent)
            })?;
    }

    tpm.context()
        .execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.evict_control(Provision::Owner, sealed_data_object.into(), persistent)
        })?;

    Ok(())
}
