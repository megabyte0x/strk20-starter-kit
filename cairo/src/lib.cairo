pub mod commitment;
pub mod publication;

use starknet::ContractAddress;

// Must match privacy::objects::OpenNoteDeposit (positional Serde).
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct OpenNoteDeposit {
    pub note_id: felt252,
    pub token: ContractAddress,
    pub amount: u128,
}

#[starknet::interface]
pub trait IErc20<TState> {
    fn balance_of(self: @TState, account: ContractAddress) -> u256;
    fn approve(ref self: TState, spender: ContractAddress, amount: u256) -> bool;
}

#[starknet::interface]
pub trait ICanaryCommitmentHelper<TState> {
    // Called by the privacy pool via selector!("privacy_invoke"). The fields
    // deliberately match the wallet action in src/features/wallet/strk20.ts.
    fn privacy_invoke(
        ref self: TState,
        domain_hash: felt252,
        organization_id_hash: felt252,
        report_id_hash: felt252,
        encrypted_digest_hash: felt252,
        report_hash: felt252,
        author_public_key_hash: felt252,
        token: ContractAddress,
        amount: u128,
        pool_address: ContractAddress,
        note_id: felt252,
    ) -> Span<OpenNoteDeposit>;
    fn get_commitment(self: @TState, report_id_hash: felt252) -> CommitmentRecord;
}

#[derive(Serde, Copy, Drop, PartialEq, Debug, starknet::Store)]
pub struct CommitmentRecord {
    pub encrypted_digest_hash: felt252,
    pub report_hash: felt252,
    pub author_public_key_hash: felt252,
    pub token: ContractAddress,
    pub amount: u128,
    pub note_id: felt252,
}

#[starknet::contract]
mod CanaryCommitmentHelper {
    use starknet::storage::{
        Map, StoragePathEntry, StoragePointerReadAccess, StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address};
    use super::{CommitmentRecord, IErc20Dispatcher, IErc20DispatcherTrait, OpenNoteDeposit};
    use super::commitment::{CommitmentRequest, is_valid_commitment};

    mod errors {
        pub const BAD_POOL: felt252 = 'BAD_POOL';
        pub const BAD_TOKEN: felt252 = 'BAD_TOKEN';
        pub const BAD_DOMAIN: felt252 = 'BAD_DOMAIN';
        pub const BAD_ORG: felt252 = 'BAD_ORG';
        pub const BAD_COMMITMENT: felt252 = 'BAD_COMMITMENT';
        pub const REPORT_EXISTS: felt252 = 'REPORT_EXISTS';
    }

    #[storage]
    struct Storage {
        pool_address: ContractAddress,
        token: ContractAddress,
        domain_hash: felt252,
        organization_id_hash: felt252,
        used_report_ids: Map<felt252, bool>,
        commitments: Map<felt252, CommitmentRecord>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        CommitmentRecorded: CommitmentRecorded,
    }

    #[derive(Drop, starknet::Event)]
    struct CommitmentRecorded {
        #[key]
        report_id_hash: felt252,
        encrypted_digest_hash: felt252,
        report_hash: felt252,
        author_public_key_hash: felt252,
        amount: u128,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        pool_address: ContractAddress,
        token: ContractAddress,
        domain_hash: felt252,
        organization_id_hash: felt252,
    ) {
        assert(domain_hash != 0, errors::BAD_DOMAIN);
        assert(organization_id_hash != 0, errors::BAD_ORG);
        self.pool_address.write(pool_address);
        self.token.write(token);
        self.domain_hash.write(domain_hash);
        self.organization_id_hash.write(organization_id_hash);
    }

    #[abi(embed_v0)]
    impl HelperImpl of super::ICanaryCommitmentHelper<ContractState> {
        fn privacy_invoke(
            ref self: ContractState,
            domain_hash: felt252,
            organization_id_hash: felt252,
            report_id_hash: felt252,
            encrypted_digest_hash: felt252,
            report_hash: felt252,
            author_public_key_hash: felt252,
            token: ContractAddress,
            amount: u128,
            pool_address: ContractAddress,
            note_id: felt252,
        ) -> Span<OpenNoteDeposit> {
            let caller = get_caller_address();
            assert(caller == self.pool_address.read(), errors::BAD_POOL);
            assert(pool_address == caller, errors::BAD_POOL);
            assert(token == self.token.read(), errors::BAD_TOKEN);
            assert(domain_hash == self.domain_hash.read(), errors::BAD_DOMAIN);
            assert(organization_id_hash == self.organization_id_hash.read(), errors::BAD_ORG);
            assert(!self.used_report_ids.entry(report_id_hash).read(), errors::REPORT_EXISTS);

            let request = CommitmentRequest {
                domain_hash,
                organization_id_hash,
                report_id_hash,
                encrypted_digest_hash,
                report_hash,
                author_public_key_hash,
                token,
                amount,
                pool_address,
                note_id,
            };
            assert(is_valid_commitment(@request), errors::BAD_COMMITMENT);

            let erc20 = IErc20Dispatcher { contract_address: token };
            // The pool has already withdrawn the declared amount to this helper.
            // Approve exactly that amount; never sweep unrelated helper balances.
            erc20.approve(pool_address, u256 { low: amount.into(), high: 0 });

            self.used_report_ids.entry(report_id_hash).write(true);
            self.commitments.entry(report_id_hash).write(CommitmentRecord {
                encrypted_digest_hash,
                report_hash,
                author_public_key_hash,
                token,
                amount,
                note_id,
            });
            self.emit(CommitmentRecorded {
                report_id_hash,
                encrypted_digest_hash,
                report_hash,
                author_public_key_hash,
                amount,
            });

            array![OpenNoteDeposit { note_id, token, amount }].span()
        }

        fn get_commitment(self: @ContractState, report_id_hash: felt252) -> CommitmentRecord {
            self.commitments.entry(report_id_hash).read()
        }
    }
}
