use starknet::syscalls::{call_contract_syscall, deploy_syscall};
use starknet::testing::{pop_log, pop_log_raw, set_contract_address};
use starknet::{ContractAddress, SyscallResultTrait};
use strk20_invoke_helper::OpenNoteDeposit;
use strk20_invoke_helper::publication::{
    CANARY_PUBLISH_DOMAIN_HASH, CanaryPublicationHelper, ICanaryPublicationHelperDispatcher,
    ICanaryPublicationHelperDispatcherTrait,
};

const POOL: felt252 = 0x111;
const OPERATOR: felt252 = 0x222;
const OPERATOR_ATTESTATION_PUBLIC_KEY: felt252 = 0x333;
const REPORT_ID_HASH: felt252 = 0x444;
const ARTIFACT_SHA256_HIGH: u128 = 0x555;
const ARTIFACT_SHA256_LOW: u128 = 0x666;
const AUTHOR_PUBLIC_KEY_HASH: felt252 = 0x777;
const NOTE_ID: felt252 = 0x888;
const AMOUNT: u128 = 0x999;
const UNDERSCORE_DOMAIN_HASH: felt252 =
    0x12cc7db6f30768fe12bd0d3113c9661fdf55efc87d67b49fd99b6d0aa9341ad;

#[starknet::interface]
trait ITestToken<TState> {
    fn approve(ref self: TState, spender: ContractAddress, amount: u256) -> bool;
    fn allowance(self: @TState, owner: ContractAddress, spender: ContractAddress) -> u256;
}

#[starknet::interface]
trait IFalseReturnToken<TState> {
    fn approve(ref self: TState, spender: ContractAddress, amount: u256) -> bool;
}

#[starknet::contract]
mod FalseReturnToken {
    use starknet::ContractAddress;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl FalseReturnTokenImpl of super::IFalseReturnToken<ContractState> {
        fn approve(ref self: ContractState, spender: ContractAddress, amount: u256) -> bool {
            let _ = spender;
            let _ = amount;
            false
        }
    }
}

#[starknet::interface]
trait IReentrantToken<TState> {
    fn approve(ref self: TState, spender: ContractAddress, amount: u256) -> bool;
    fn set_helper(ref self: TState, helper_address: ContractAddress);
    fn callback_was_rejected(self: @TState) -> bool;
}

#[starknet::contract]
mod ReentrantToken {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::syscalls::call_contract_syscall;
    use starknet::{ContractAddress, get_contract_address};
    use strk20_invoke_helper::publication::CANARY_PUBLISH_DOMAIN_HASH;
    use super::{
        AMOUNT, ARTIFACT_SHA256_HIGH, ARTIFACT_SHA256_LOW, AUTHOR_PUBLIC_KEY_HASH, NOTE_ID,
        REPORT_ID_HASH,
    };

    #[storage]
    struct Storage {
        helper_address: ContractAddress,
        entered: bool,
        callback_was_rejected: bool,
    }

    #[abi(embed_v0)]
    impl ReentrantTokenImpl of super::IReentrantToken<ContractState> {
        fn approve(ref self: ContractState, spender: ContractAddress, amount: u256) -> bool {
            let _ = spender;
            let _ = amount;
            if !self.entered.read() {
                self.entered.write(true);
                let token_and_pool = get_contract_address();
                let callback_calldata = array![
                    CANARY_PUBLISH_DOMAIN_HASH, REPORT_ID_HASH, ARTIFACT_SHA256_HIGH.into(),
                    ARTIFACT_SHA256_LOW.into(), AUTHOR_PUBLIC_KEY_HASH, token_and_pool.into(),
                    AMOUNT.into(), token_and_pool.into(), NOTE_ID,
                ];
                let callback = call_contract_syscall(
                    self.helper_address.read(),
                    selector!("privacy_invoke"),
                    callback_calldata.span(),
                );
                self.callback_was_rejected.write(callback.is_err());
            }
            true
        }

        fn set_helper(ref self: ContractState, helper_address: ContractAddress) {
            self.helper_address.write(helper_address);
        }

        fn callback_was_rejected(self: @ContractState) -> bool {
            self.callback_was_rejected.read()
        }
    }
}

#[starknet::contract]
mod TestToken {
    use starknet::storage::{
        Map, StoragePathEntry, StoragePointerReadAccess, StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address};

    #[storage]
    struct Storage {
        allowances: Map<(ContractAddress, ContractAddress), u256>,
    }

    #[abi(embed_v0)]
    impl TestTokenImpl of super::ITestToken<ContractState> {
        fn approve(ref self: ContractState, spender: ContractAddress, amount: u256) -> bool {
            self.allowances.entry((get_caller_address(), spender)).write(amount);
            true
        }

        fn allowance(
            self: @ContractState, owner: ContractAddress, spender: ContractAddress,
        ) -> u256 {
            self.allowances.entry((owner, spender)).read()
        }
    }
}

fn address(value: felt252) -> ContractAddress {
    value.try_into().unwrap()
}

fn deploy_token() -> ITestTokenDispatcher {
    let (contract_address, _) = deploy_syscall(
        TestToken::TEST_CLASS_HASH.try_into().unwrap(), 0, array![].span(), false,
    )
        .unwrap_syscall();
    ITestTokenDispatcher { contract_address }
}

fn deploy_false_return_token() -> ContractAddress {
    let (contract_address, _) = deploy_syscall(
        FalseReturnToken::TEST_CLASS_HASH.try_into().unwrap(), 0, array![].span(), false,
    )
        .unwrap_syscall();
    contract_address
}

fn deploy_reentrant_token() -> IReentrantTokenDispatcher {
    let (contract_address, _) = deploy_syscall(
        ReentrantToken::TEST_CLASS_HASH.try_into().unwrap(), 0, array![].span(), false,
    )
        .unwrap_syscall();
    IReentrantTokenDispatcher { contract_address }
}

fn deploy_helper_for_pool(pool_address: ContractAddress) -> ICanaryPublicationHelperDispatcher {
    let constructor_calldata = array![
        pool_address.into(), OPERATOR, OPERATOR_ATTESTATION_PUBLIC_KEY,
    ];
    let (contract_address, _) = deploy_syscall(
        CanaryPublicationHelper::TEST_CLASS_HASH.try_into().unwrap(),
        0,
        constructor_calldata.span(),
        false,
    )
        .unwrap_syscall();
    ICanaryPublicationHelperDispatcher { contract_address }
}

fn deploy_helper() -> ICanaryPublicationHelperDispatcher {
    deploy_helper_for_pool(address(POOL))
}

fn publish_calldata(
    domain_hash: felt252,
    report_id_hash: felt252,
    artifact_sha256_high: u128,
    artifact_sha256_low: u128,
    author_public_key_hash: felt252,
    token: ContractAddress,
    amount: u128,
    pool_address: ContractAddress,
    note_id: felt252,
) -> Array<felt252> {
    array![
        domain_hash, report_id_hash, artifact_sha256_high.into(), artifact_sha256_low.into(),
        author_public_key_hash, token.into(), amount.into(), pool_address.into(), note_id,
    ]
}

fn publish_valid_report(
    helper: ICanaryPublicationHelperDispatcher, token: ContractAddress,
) -> Span<OpenNoteDeposit> {
    helper
        .privacy_invoke(
            CANARY_PUBLISH_DOMAIN_HASH,
            REPORT_ID_HASH,
            ARTIFACT_SHA256_HIGH,
            ARTIFACT_SHA256_LOW,
            AUTHOR_PUBLIC_KEY_HASH,
            token,
            AMOUNT,
            address(POOL),
            NOTE_ID,
        )
}

#[test]
fn constructor_sets_public_verification_views_and_rejects_zero_critical_configuration() {
    let helper = deploy_helper();

    assert_eq!(helper.get_operator_attestation_public_key(), OPERATOR_ATTESTATION_PUBLIC_KEY);
    assert_eq!(helper.get_next_batch_sequence(), 0);
    assert_eq!(helper.get_published_report_count(), 0);
    assert_eq!(helper.get_last_batch_report_count(), 0);
    assert_eq!(helper.get_last_batch_digest(), (0, 0));
    assert(!helper.is_report_published(REPORT_ID_HASH), 'report must start unused');

    let zero_pool = array![0, OPERATOR, OPERATOR_ATTESTATION_PUBLIC_KEY];
    assert(
        deploy_syscall(
            CanaryPublicationHelper::TEST_CLASS_HASH.try_into().unwrap(),
            1,
            zero_pool.span(),
            false,
        )
            .is_err(),
        'zero pool must fail',
    );
    let zero_operator = array![POOL, 0, OPERATOR_ATTESTATION_PUBLIC_KEY];
    assert(
        deploy_syscall(
            CanaryPublicationHelper::TEST_CLASS_HASH.try_into().unwrap(),
            2,
            zero_operator.span(),
            false,
        )
            .is_err(),
        'zero operator must fail',
    );
    let zero_key = array![POOL, OPERATOR, 0];
    assert(
        deploy_syscall(
            CanaryPublicationHelper::TEST_CLASS_HASH.try_into().unwrap(), 3, zero_key.span(), false,
        )
            .is_err(),
        'zero attestation key must fail',
    );
}

#[test]
fn publication_domain_constant_is_the_task_3_felt_and_underscore_domain_is_rejected() {
    assert_eq!(
        CANARY_PUBLISH_DOMAIN_HASH,
        0xe75efc8c2cad0fa1d85bbdd4220ed5b900b7dc26e3e55b5d60a9768f826b8d,
    );
    assert(CANARY_PUBLISH_DOMAIN_HASH != UNDERSCORE_DOMAIN_HASH, 'domains must differ');

    let token = deploy_token();
    let helper = deploy_helper();
    set_contract_address(address(POOL));
    let calldata = publish_calldata(
        UNDERSCORE_DOMAIN_HASH,
        REPORT_ID_HASH,
        ARTIFACT_SHA256_HIGH,
        ARTIFACT_SHA256_LOW,
        AUTHOR_PUBLIC_KEY_HASH,
        token.contract_address,
        AMOUNT,
        address(POOL),
        NOTE_ID,
    );

    assert(
        call_contract_syscall(helper.contract_address, selector!("privacy_invoke"), calldata.span())
            .is_err(),
        'underscore domain must fail',
    );
    assert(!helper.is_report_published(REPORT_ID_HASH), 'failed publish consumed');
    assert_eq!(pop_log_raw(helper.contract_address), None);
}

#[test]
fn pool_publish_approves_and_returns_exact_open_note_then_emits_and_marks_report() {
    let token = deploy_token();
    let helper = deploy_helper();
    set_contract_address(address(POOL));

    assert(!helper.is_report_published(REPORT_ID_HASH), 'report must start unused');
    let deposits = publish_valid_report(helper, token.contract_address);

    assert_eq!(deposits.len(), 1);
    assert_eq!(
        *deposits.at(0),
        OpenNoteDeposit { note_id: NOTE_ID, token: token.contract_address, amount: AMOUNT },
    );
    assert_eq!(
        token.allowance(helper.contract_address, address(POOL)),
        u256 { low: AMOUNT.into(), high: 0 },
    );
    assert(helper.is_report_published(REPORT_ID_HASH), 'publish not consumed');
    assert_eq!(
        pop_log(helper.contract_address),
        Some(
            CanaryPublicationHelper::Event::ReportPublished(
                CanaryPublicationHelper::ReportPublished {
                    report_sequence: 0,
                    report_id_hash: REPORT_ID_HASH,
                    artifact_sha256_high: ARTIFACT_SHA256_HIGH,
                    artifact_sha256_low: ARTIFACT_SHA256_LOW,
                    author_public_key_hash: AUTHOR_PUBLIC_KEY_HASH,
                },
            ),
        ),
    );
    assert_eq!(helper.get_published_report_count(), 1);
    assert_eq!(pop_log_raw(helper.contract_address), None);
}

#[test]
fn false_returning_approve_reverts_without_consuming_report_or_emitting_event() {
    let token = deploy_false_return_token();
    let helper = deploy_helper();
    set_contract_address(address(POOL));
    let calldata = publish_calldata(
        CANARY_PUBLISH_DOMAIN_HASH,
        REPORT_ID_HASH,
        ARTIFACT_SHA256_HIGH,
        ARTIFACT_SHA256_LOW,
        AUTHOR_PUBLIC_KEY_HASH,
        token,
        AMOUNT,
        address(POOL),
        NOTE_ID,
    );

    assert(
        call_contract_syscall(helper.contract_address, selector!("privacy_invoke"), calldata.span())
            .is_err(),
        'false approve accepted',
    );
    assert(!helper.is_report_published(REPORT_ID_HASH), 'false approve consumed');
    assert_eq!(pop_log_raw(helper.contract_address), None);
}

#[test]
fn replay_guard_is_consumed_before_token_callback_and_only_outer_publish_emits() {
    let token = deploy_reentrant_token();
    let helper = deploy_helper_for_pool(token.contract_address);
    token.set_helper(helper.contract_address);
    set_contract_address(token.contract_address);

    let deposits = helper
        .privacy_invoke(
            CANARY_PUBLISH_DOMAIN_HASH,
            REPORT_ID_HASH,
            ARTIFACT_SHA256_HIGH,
            ARTIFACT_SHA256_LOW,
            AUTHOR_PUBLIC_KEY_HASH,
            token.contract_address,
            AMOUNT,
            token.contract_address,
            NOTE_ID,
        );

    assert(token.callback_was_rejected(), 'callback replay accepted');
    assert_eq!(deposits.len(), 1);
    assert(helper.is_report_published(REPORT_ID_HASH), 'publish not consumed');
    assert_eq!(
        pop_log(helper.contract_address),
        Some(
            CanaryPublicationHelper::Event::ReportPublished(
                CanaryPublicationHelper::ReportPublished {
                    report_sequence: 0,
                    report_id_hash: REPORT_ID_HASH,
                    artifact_sha256_high: ARTIFACT_SHA256_HIGH,
                    artifact_sha256_low: ARTIFACT_SHA256_LOW,
                    author_public_key_hash: AUTHOR_PUBLIC_KEY_HASH,
                },
            ),
        ),
    );
    assert_eq!(pop_log_raw(helper.contract_address), None);
}

#[test]
fn privacy_invoke_is_pool_only_and_rejects_each_zero_publish_field_without_state_or_event() {
    let token = deploy_token();
    let helper = deploy_helper();

    let valid = publish_calldata(
        CANARY_PUBLISH_DOMAIN_HASH,
        REPORT_ID_HASH,
        ARTIFACT_SHA256_HIGH,
        ARTIFACT_SHA256_LOW,
        AUTHOR_PUBLIC_KEY_HASH,
        token.contract_address,
        AMOUNT,
        address(POOL),
        NOTE_ID,
    );
    set_contract_address(address(0x999));
    assert(
        call_contract_syscall(helper.contract_address, selector!("privacy_invoke"), valid.span())
            .is_err(),
        'non-pool caller must fail',
    );

    set_contract_address(address(POOL));
    let zero_cases = array![
        publish_calldata(
            CANARY_PUBLISH_DOMAIN_HASH,
            0,
            ARTIFACT_SHA256_HIGH,
            ARTIFACT_SHA256_LOW,
            AUTHOR_PUBLIC_KEY_HASH,
            token.contract_address,
            AMOUNT,
            address(POOL),
            NOTE_ID,
        ),
        publish_calldata(
            CANARY_PUBLISH_DOMAIN_HASH,
            REPORT_ID_HASH,
            0,
            ARTIFACT_SHA256_LOW,
            AUTHOR_PUBLIC_KEY_HASH,
            token.contract_address,
            AMOUNT,
            address(POOL),
            NOTE_ID,
        ),
        publish_calldata(
            CANARY_PUBLISH_DOMAIN_HASH,
            REPORT_ID_HASH,
            ARTIFACT_SHA256_HIGH,
            0,
            AUTHOR_PUBLIC_KEY_HASH,
            token.contract_address,
            AMOUNT,
            address(POOL),
            NOTE_ID,
        ),
        publish_calldata(
            CANARY_PUBLISH_DOMAIN_HASH,
            REPORT_ID_HASH,
            ARTIFACT_SHA256_HIGH,
            ARTIFACT_SHA256_LOW,
            0,
            token.contract_address,
            AMOUNT,
            address(POOL),
            NOTE_ID,
        ),
        publish_calldata(
            CANARY_PUBLISH_DOMAIN_HASH,
            REPORT_ID_HASH,
            ARTIFACT_SHA256_HIGH,
            ARTIFACT_SHA256_LOW,
            AUTHOR_PUBLIC_KEY_HASH,
            address(0),
            AMOUNT,
            address(POOL),
            NOTE_ID,
        ),
        publish_calldata(
            CANARY_PUBLISH_DOMAIN_HASH,
            REPORT_ID_HASH,
            ARTIFACT_SHA256_HIGH,
            ARTIFACT_SHA256_LOW,
            AUTHOR_PUBLIC_KEY_HASH,
            token.contract_address,
            0,
            address(POOL),
            NOTE_ID,
        ),
        publish_calldata(
            CANARY_PUBLISH_DOMAIN_HASH,
            REPORT_ID_HASH,
            ARTIFACT_SHA256_HIGH,
            ARTIFACT_SHA256_LOW,
            AUTHOR_PUBLIC_KEY_HASH,
            token.contract_address,
            AMOUNT,
            address(0x999),
            NOTE_ID,
        ),
        publish_calldata(
            CANARY_PUBLISH_DOMAIN_HASH,
            REPORT_ID_HASH,
            ARTIFACT_SHA256_HIGH,
            ARTIFACT_SHA256_LOW,
            AUTHOR_PUBLIC_KEY_HASH,
            token.contract_address,
            AMOUNT,
            address(POOL),
            0,
        ),
    ];
    for calldata in zero_cases {
        assert(
            call_contract_syscall(
                helper.contract_address, selector!("privacy_invoke"), calldata.span(),
            )
                .is_err(),
            'invalid publish field must fail',
        );
    }

    assert(!helper.is_report_published(REPORT_ID_HASH), 'failures cannot consume report');
    assert_eq!(pop_log_raw(helper.contract_address), None);
}

#[test]
fn duplicate_report_reverts_without_a_second_event_or_state_rewrite() {
    let token = deploy_token();
    let helper = deploy_helper();
    set_contract_address(address(POOL));
    let _ = publish_valid_report(helper, token.contract_address);
    let first_event: Option<CanaryPublicationHelper::Event> = pop_log(helper.contract_address);
    assert(first_event.is_some(), 'first publish must emit');

    let duplicate = publish_calldata(
        CANARY_PUBLISH_DOMAIN_HASH,
        REPORT_ID_HASH,
        ARTIFACT_SHA256_HIGH,
        ARTIFACT_SHA256_LOW,
        AUTHOR_PUBLIC_KEY_HASH,
        token.contract_address,
        AMOUNT,
        address(POOL),
        NOTE_ID,
    );
    assert(
        call_contract_syscall(
            helper.contract_address, selector!("privacy_invoke"), duplicate.span(),
        )
            .is_err(),
        'duplicate report must fail',
    );
    assert(helper.is_report_published(REPORT_ID_HASH), 'first mark must remain');
    assert_eq!(pop_log_raw(helper.contract_address), None);
}

#[test]
fn batch_anchor_rejects_non_operator_out_of_order_and_zero_digest_without_advancing() {
    let helper = deploy_helper();

    set_contract_address(address(0x999));
    let unauthorized = array![0, 0, 1, 2];
    assert(
        call_contract_syscall(
            helper.contract_address, selector!("anchor_batch"), unauthorized.span(),
        )
            .is_err(),
        'non-operator must fail',
    );

    set_contract_address(address(OPERATOR));
    let out_of_order = array![1, 0, 1, 2];
    assert(
        call_contract_syscall(
            helper.contract_address, selector!("anchor_batch"), out_of_order.span(),
        )
            .is_err(),
        'out-of-order sequence must fail',
    );
    let zero_digest = array![0, 0, 0, 0];
    assert(
        call_contract_syscall(
            helper.contract_address, selector!("anchor_batch"), zero_digest.span(),
        )
            .is_err(),
        'zero digest must fail',
    );

    assert_eq!(helper.get_next_batch_sequence(), 0);
    assert_eq!(helper.get_last_batch_report_count(), 0);
    assert_eq!(helper.get_last_batch_digest(), (0, 0));
    assert_eq!(pop_log_raw(helper.contract_address), None);
}

#[test]
fn second_batch_event_uses_stored_previous_digest_then_advances_state() {
    let helper = deploy_helper();
    set_contract_address(address(OPERATOR));

    helper.anchor_batch(0, 0, 0x1111, 0x2222);
    helper.anchor_batch(1, 0, 0x3333, 0x4444);

    assert_eq!(
        pop_log(helper.contract_address),
        Some(
            CanaryPublicationHelper::Event::BatchAnchored(
                CanaryPublicationHelper::BatchAnchored {
                    sequence: 0,
                    report_count: 0,
                    batch_sha256_high: 0x1111,
                    batch_sha256_low: 0x2222,
                    previous_batch_sha256_high: 0,
                    previous_batch_sha256_low: 0,
                },
            ),
        ),
    );
    assert_eq!(
        pop_log(helper.contract_address),
        Some(
            CanaryPublicationHelper::Event::BatchAnchored(
                CanaryPublicationHelper::BatchAnchored {
                    sequence: 1,
                    report_count: 0,
                    batch_sha256_high: 0x3333,
                    batch_sha256_low: 0x4444,
                    previous_batch_sha256_high: 0x1111,
                    previous_batch_sha256_low: 0x2222,
                },
            ),
        ),
    );
    assert_eq!(pop_log_raw(helper.contract_address), None);
    assert_eq!(helper.get_next_batch_sequence(), 2);
    assert_eq!(helper.get_last_batch_report_count(), 0);
    assert_eq!(helper.get_last_batch_digest(), (0x3333, 0x4444));
}

#[test]
fn batch_frontier_is_exclusive_bounded_and_nondecreasing_across_interleaved_reports() {
    let token = deploy_token();
    let helper = deploy_helper();
    set_contract_address(address(POOL));
    let _ = publish_valid_report(helper, token.contract_address);
    assert_eq!(helper.get_published_report_count(), 1);
    let _: Option<CanaryPublicationHelper::Event> = pop_log(helper.contract_address);

    set_contract_address(address(OPERATOR));
    helper.anchor_batch(0, 0, 0x1111, 0x2222);

    let beyond_published = array![1, 2, 0x3333, 0x4444];
    assert(
        call_contract_syscall(
            helper.contract_address, selector!("anchor_batch"), beyond_published.span(),
        )
            .is_err(),
        'future frontier failed',
    );
    helper.anchor_batch(1, 1, 0x3333, 0x4444);

    let decreasing = array![2, 0, 0x5555, 0x6666];
    assert(
        call_contract_syscall(
            helper.contract_address, selector!("anchor_batch"), decreasing.span(),
        )
            .is_err(),
        'frontier rewind failed',
    );

    assert_eq!(helper.get_next_batch_sequence(), 2);
    assert_eq!(helper.get_last_batch_report_count(), 1);
    assert_eq!(
        pop_log(helper.contract_address),
        Some(
            CanaryPublicationHelper::Event::BatchAnchored(
                CanaryPublicationHelper::BatchAnchored {
                    sequence: 0,
                    report_count: 0,
                    batch_sha256_high: 0x1111,
                    batch_sha256_low: 0x2222,
                    previous_batch_sha256_high: 0,
                    previous_batch_sha256_low: 0,
                },
            ),
        ),
    );
    assert_eq!(
        pop_log(helper.contract_address),
        Some(
            CanaryPublicationHelper::Event::BatchAnchored(
                CanaryPublicationHelper::BatchAnchored {
                    sequence: 1,
                    report_count: 1,
                    batch_sha256_high: 0x3333,
                    batch_sha256_low: 0x4444,
                    previous_batch_sha256_high: 0x1111,
                    previous_batch_sha256_low: 0x2222,
                },
            ),
        ),
    );
    assert_eq!(pop_log_raw(helper.contract_address), None);
}
