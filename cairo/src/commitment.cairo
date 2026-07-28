use starknet::ContractAddress;

/// Wallet-supplied commitment metadata. No plaintext report content or viewing
/// key is accepted by the helper.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct CommitmentRequest {
    pub domain_hash: felt252,
    pub organization_id_hash: felt252,
    pub report_id_hash: felt252,
    pub encrypted_digest_hash: felt252,
    pub report_hash: felt252,
    pub author_public_key_hash: felt252,
    pub token: ContractAddress,
    pub amount: u128,
    pub pool_address: ContractAddress,
    pub note_id: felt252,
}

/// Reject incomplete metadata before the helper grants the pool an allowance.
pub fn is_valid_commitment(request: @CommitmentRequest) -> bool {
    let request = *request;
    request.domain_hash != 0
        && request.organization_id_hash != 0
        && request.report_id_hash != 0
        && request.encrypted_digest_hash != 0
        && request.report_hash != 0
        && request.author_public_key_hash != 0
        && request.amount != 0
        && request.note_id != 0
}
