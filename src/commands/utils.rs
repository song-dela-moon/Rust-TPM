use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use std::path::Path;
use tss_esapi::{
    attributes::ObjectAttributesBuilder,
    constants::SessionType,
    interface_types::{
        algorithm::{HashingAlgorithm, PublicAlgorithm},
        key_bits::RsaKeyBits,
        resource_handles::Hierarchy,
        session_handles::PolicySession,
    },
    structures::{
        CreatePrimaryKeyResult, Digest as TssDigest, PcrSelectionList, PcrSelectionListBuilder,
        PcrSlot, PublicBuilder, PublicKeyRsa, PublicRsaParametersBuilder, RsaScheme,
        SymmetricDefinition, SymmetricDefinitionObject,
    },
    Context,
};

pub enum PcrPolicy {
    Strong,
    Weak,
}

impl PcrPolicy {
    pub fn create_pcr_selection(&self) -> Result<PcrSelectionList> {
        Ok(match self {
            PcrPolicy::Strong => PcrSelectionListBuilder::new().with_selection(
                HashingAlgorithm::Sha256,
                &[
                    PcrSlot::Slot0,
                    PcrSlot::Slot2,
                    PcrSlot::Slot4,
                    PcrSlot::Slot8,
                    PcrSlot::Slot9,
                ],
            ),
            PcrPolicy::Weak => PcrSelectionListBuilder::new()
                .with_selection(HashingAlgorithm::Sha256, &[PcrSlot::Slot0]),
        }
        .build()?)
    }
}

// Use the same default attributes and parameters as tpm2-tools.
pub fn start_policy_session(context: &mut Context) -> Result<PolicySession> {
    let auth_session = context
        .start_auth_session(
            None,
            None,
            None,
            SessionType::Policy,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )?
        .ok_or_else(|| anyhow!("Failed to create auth session"))?;

    let policy_session = PolicySession::try_from(auth_session)?;
    Ok(policy_session)
}

pub fn count_block_devices() -> usize {
    let sys_block = Path::new("/sys/block");
    let mut count = 0;

    if let Ok(entries) = std::fs::read_dir(sys_block) {
        for entry in entries.flatten() {
            if Path::new(&format!(
                "/sys/block/{}/device",
                entry.file_name().to_string_lossy()
            ))
            .exists()
            {
                count += 1;
            }
        }
    }
    count
}

pub fn create_primary(context: &mut Context) -> Result<CreatePrimaryKeyResult> {
    // TPM-Rev-2.0-Part-1-Architecture-01.16; Page 162-163; 25.1
    let object_attributes = ObjectAttributesBuilder::new()
        .with_restricted(true)
        .with_decrypt(true)
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .build()?;

    // Use the same default attributes and parameters as tpm2-tools.
    let rsa_parameters = PublicRsaParametersBuilder::new()
        .with_key_bits(RsaKeyBits::Rsa2048)
        .with_scheme(RsaScheme::Null)
        .with_symmetric(SymmetricDefinitionObject::AES_128_CFB)
        .with_is_signing_key(false)
        .with_restricted(true)
        .with_is_decryption_key(true)
        .build()?;

    // TPM-Rev-2.0-Part-1-Architecture-01.16; Page 163; 25.1
    let public_create_primary = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Rsa)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(object_attributes)
        .with_rsa_parameters(rsa_parameters)
        .with_rsa_unique_identifier(PublicKeyRsa::default())
        .build()?;

    let primary_key = context.execute_with_nullauth_session(|ctx| {
        ctx.create_primary(
            Hierarchy::Endorsement,
            public_create_primary,
            None,
            None,
            None,
            None,
        )
    })?;

    Ok(primary_key)
}

// The code targets TPM revision 1.16 for broad hardware compatibility.

// TPM-Rev-2.0-Part-1-Architecture-01.16; Page 83-84; 17.5
// TPM-Rev-2.0-Part-3-Commands-01.16; Page 254; 23.7.1
pub fn calculate_pcr_hash(digests: &[TssDigest]) -> Result<TssDigest> {
    let mut pcr_concat = Vec::new();
    for digest in digests {
        pcr_concat.extend_from_slice(digest.value());
    }
    let hash = Sha256::digest(&pcr_concat);
    let pcr_digest = TssDigest::try_from(hash.as_slice())?;
    Ok(pcr_digest)
}
