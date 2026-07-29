use starknet::ContractAddress;
use super::OpenNoteDeposit;

/// starknetKeccak("CANARY_PUBLISH:V1"). This must match the first felt emitted
/// by `buildPublishAnchorInvoke` in the application.
pub const CANARY_PUBLISH_DOMAIN_HASH: felt252 =
    0xe75efc8c2cad0fa1d85bbdd4220ed5b900b7dc26e3e55b5d60a9768f826b8d;

#[starknet::interface]
pub trait ICanaryPublicationHelper<TState> {
    fn privacy_invoke(
        ref self: TState,
        domain_hash: felt252,
        report_id_hash: felt252,
        artifact_sha256_high: u128,
        artifact_sha256_low: u128,
        author_public_key_hash: felt252,
        token: ContractAddress,
        amount: u128,
        pool_address: ContractAddress,
        note_id: felt252,
    ) -> Span<OpenNoteDeposit>;

    fn anchor_batch(
        ref self: TState,
        sequence: u64,
        report_count: u64,
        batch_sha256_high: u128,
        batch_sha256_low: u128,
    );

    fn is_report_published(self: @TState, report_id_hash: felt252) -> bool;
    fn get_operator_attestation_public_key(self: @TState) -> felt252;
    fn get_next_batch_sequence(self: @TState) -> u64;
    fn get_published_report_count(self: @TState) -> u64;
    fn get_last_batch_report_count(self: @TState) -> u64;
    fn get_last_batch_digest(self: @TState) -> (u128, u128);
}

#[starknet::contract]
pub mod CanaryPublicationHelper {
    use core::num::traits::Zero;
    use starknet::storage::{
        Map, StoragePathEntry, StoragePointerReadAccess, StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address};
    use crate::{IErc20Dispatcher, IErc20DispatcherTrait};
    use super::{CANARY_PUBLISH_DOMAIN_HASH, ICanaryPublicationHelper, OpenNoteDeposit};

    mod errors {
        pub const BAD_POOL: felt252 = 'BAD_POOL';
        pub const BAD_OPERATOR: felt252 = 'BAD_OPERATOR';
        pub const BAD_ATTESTATION_KEY: felt252 = 'BAD_ATTESTATION_KEY';
        pub const BAD_DOMAIN: felt252 = 'BAD_DOMAIN';
        pub const BAD_PUBLICATION: felt252 = 'BAD_PUBLICATION';
        pub const REPORT_PUBLISHED: felt252 = 'REPORT_PUBLISHED';
        pub const APPROVAL_FAILED: felt252 = 'APPROVAL_FAILED';
        pub const BAD_SEQUENCE: felt252 = 'BAD_SEQUENCE';
        pub const BAD_REPORT_FRONTIER: felt252 = 'BAD_REPORT_FRONTIER';
        pub const ZERO_BATCH_DIGEST: felt252 = 'ZERO_BATCH_DIGEST';
    }

    #[storage]
    struct Storage {
        pool_address: ContractAddress,
        operator_account_address: ContractAddress,
        operator_attestation_public_key: felt252,
        published_report_ids: Map<felt252, bool>,
        published_report_count: u64,
        next_batch_sequence: u64,
        last_batch_report_count: u64,
        last_batch_sha256_high: u128,
        last_batch_sha256_low: u128,
    }

    #[event]
    #[derive(Copy, Drop, Debug, PartialEq, starknet::Event)]
    pub enum Event {
        ReportPublished: ReportPublished,
        BatchAnchored: BatchAnchored,
    }

    #[derive(Copy, Drop, Debug, PartialEq, starknet::Event)]
    pub struct ReportPublished {
        #[key]
        pub report_sequence: u64,
        #[key]
        pub report_id_hash: felt252,
        pub artifact_sha256_high: u128,
        pub artifact_sha256_low: u128,
        pub author_public_key_hash: felt252,
    }

    #[derive(Copy, Drop, Debug, PartialEq, starknet::Event)]
    pub struct BatchAnchored {
        #[key]
        pub sequence: u64,
        pub report_count: u64,
        pub batch_sha256_high: u128,
        pub batch_sha256_low: u128,
        pub previous_batch_sha256_high: u128,
        pub previous_batch_sha256_low: u128,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        pool_address: ContractAddress,
        operator_account_address: ContractAddress,
        operator_attestation_public_key: felt252,
    ) {
        assert(pool_address.is_non_zero(), errors::BAD_POOL);
        assert(operator_account_address.is_non_zero(), errors::BAD_OPERATOR);
        assert(operator_attestation_public_key != 0, errors::BAD_ATTESTATION_KEY);

        self.pool_address.write(pool_address);
        self.operator_account_address.write(operator_account_address);
        self.operator_attestation_public_key.write(operator_attestation_public_key);
    }

    #[abi(embed_v0)]
    impl PublicationHelperImpl of ICanaryPublicationHelper<ContractState> {
        fn privacy_invoke(
            ref self: ContractState,
            domain_hash: felt252,
            report_id_hash: felt252,
            artifact_sha256_high: u128,
            artifact_sha256_low: u128,
            author_public_key_hash: felt252,
            token: ContractAddress,
            amount: u128,
            pool_address: ContractAddress,
            note_id: felt252,
        ) -> Span<OpenNoteDeposit> {
            let caller = get_caller_address();
            assert(caller == self.pool_address.read(), errors::BAD_POOL);
            assert(pool_address == caller, errors::BAD_POOL);
            assert(domain_hash == CANARY_PUBLISH_DOMAIN_HASH, errors::BAD_DOMAIN);
            assert(report_id_hash != 0, errors::BAD_PUBLICATION);
            assert(artifact_sha256_high != 0, errors::BAD_PUBLICATION);
            assert(artifact_sha256_low != 0, errors::BAD_PUBLICATION);
            assert(author_public_key_hash != 0, errors::BAD_PUBLICATION);
            assert(token.is_non_zero(), errors::BAD_PUBLICATION);
            assert(amount != 0, errors::BAD_PUBLICATION);
            assert(note_id != 0, errors::BAD_PUBLICATION);
            assert(
                !self.published_report_ids.entry(report_id_hash).read(), errors::REPORT_PUBLISHED,
            );

            let report_sequence = self.published_report_count.read();
            self.published_report_ids.entry(report_id_hash).write(true);
            self.published_report_count.write(report_sequence + 1);

            // Consume the report before calling the caller-supplied token. A
            // failed/reverted approval rolls this effect back atomically.
            let approved = IErc20Dispatcher { contract_address: token }
                .approve(pool_address, u256 { low: amount.into(), high: 0 });
            assert(approved, errors::APPROVAL_FAILED);

            self
                .emit(
                    ReportPublished {
                        report_sequence,
                        report_id_hash,
                        artifact_sha256_high,
                        artifact_sha256_low,
                        author_public_key_hash,
                    },
                );

            array![OpenNoteDeposit { note_id, token, amount }].span()
        }

        fn anchor_batch(
            ref self: ContractState,
            sequence: u64,
            report_count: u64,
            batch_sha256_high: u128,
            batch_sha256_low: u128,
        ) {
            assert(
                get_caller_address() == self.operator_account_address.read(), errors::BAD_OPERATOR,
            );
            assert(sequence == self.next_batch_sequence.read(), errors::BAD_SEQUENCE);
            assert(
                report_count >= self.last_batch_report_count.read()
                    && report_count <= self.published_report_count.read(),
                errors::BAD_REPORT_FRONTIER,
            );
            assert(batch_sha256_high != 0 || batch_sha256_low != 0, errors::ZERO_BATCH_DIGEST);

            self
                .emit(
                    BatchAnchored {
                        sequence,
                        report_count,
                        batch_sha256_high,
                        batch_sha256_low,
                        previous_batch_sha256_high: self.last_batch_sha256_high.read(),
                        previous_batch_sha256_low: self.last_batch_sha256_low.read(),
                    },
                );
            self.last_batch_sha256_high.write(batch_sha256_high);
            self.last_batch_sha256_low.write(batch_sha256_low);
            self.last_batch_report_count.write(report_count);
            self.next_batch_sequence.write(sequence + 1);
        }

        fn is_report_published(self: @ContractState, report_id_hash: felt252) -> bool {
            self.published_report_ids.entry(report_id_hash).read()
        }

        fn get_operator_attestation_public_key(self: @ContractState) -> felt252 {
            self.operator_attestation_public_key.read()
        }

        fn get_next_batch_sequence(self: @ContractState) -> u64 {
            self.next_batch_sequence.read()
        }

        fn get_published_report_count(self: @ContractState) -> u64 {
            self.published_report_count.read()
        }

        fn get_last_batch_report_count(self: @ContractState) -> u64 {
            self.last_batch_report_count.read()
        }

        fn get_last_batch_digest(self: @ContractState) -> (u128, u128) {
            (self.last_batch_sha256_high.read(), self.last_batch_sha256_low.read())
        }
    }
}
