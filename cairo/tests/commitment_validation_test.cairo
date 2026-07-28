use starknet::ContractAddress;
use strk20_invoke_helper::commitment::{CommitmentRequest, is_valid_commitment};

fn address(value: felt252) -> ContractAddress {
    value.try_into().unwrap()
}

#[test]
fn accepts_a_complete_sepolia_commitment_request() {
    let request = CommitmentRequest {
        domain_hash: 'CANARY_COMMITMENT_V1',
        organization_id_hash: 1,
        report_id_hash: 2,
        encrypted_digest_hash: 3,
        report_hash: 4,
        author_public_key_hash: 5,
        token: address(0x123),
        amount: 1,
        pool_address: address(0x456),
        note_id: 6,
    };

    assert(is_valid_commitment(@request), 'expected valid request');
}

#[test]
fn rejects_a_zero_value_commitment() {
    let request = CommitmentRequest {
        domain_hash: 'CANARY_COMMITMENT_V1',
        organization_id_hash: 1,
        report_id_hash: 2,
        encrypted_digest_hash: 3,
        report_hash: 4,
        author_public_key_hash: 5,
        token: address(0x123),
        amount: 0,
        pool_address: address(0x456),
        note_id: 6,
    };

    assert(!is_valid_commitment(@request), 'zero amount must fail');
}
