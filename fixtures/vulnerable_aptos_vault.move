// MoveGuard-MCP Benchmark Fixture A: Intentionally Vulnerable Aptos Move 2.x Vault
// Triggers all 16 Move/Aptos security detectors (MG-01..MG-16) deterministically.

module oddball_vault::vulnerable_aptos_vault {
    use std::signer;
    use std::vector;
    use aptos_framework::account;
    use aptos_framework::code;
    use aptos_framework::coin;
    use aptos_framework::event;
    use aptos_framework::object::{Self, Object};
    use aptos_framework::randomness;
    use aptos_framework::timestamp;

    const SIGNER_SECRET: vector<u8> = x"deadbeefcafebabe1122334455667788";

    struct AdminConfig has key {
        admin: address,
        signer_cap: account::SignerCapability,
        fee_bps: u64,
        holders: vector<address>,
        legacy_events: event::EventHandle<u64>,
    }

    struct VaultTicket has key {
        value: u64,
    }

    public fun get_signer_cap(addr: address): account::SignerCapability acquires AdminConfig {
        assert!(exists<AdminConfig>(addr), 1);
        let AdminConfig { admin: _, signer_cap, fee_bps: _, holders: _, legacy_events } = move_from<AdminConfig>(addr);
        event::destroy_handle(legacy_events);
        signer_cap
    }

    public entry fun upgrade_package(caller: &signer, meta: vector<u8>, blobs: vector<vector<u8>>) {
        code::publish_package_txn(caller, meta, blobs);
    }

    public entry fun set_admin(caller: &signer, new_admin: address) acquires AdminConfig {
        let cfg = borrow_global_mut<AdminConfig>(@oddball_vault);
        cfg.admin = new_admin;
    }

    public entry fun deposit_generic<CoinType>(user: &signer, amount: u64) {
        let coins = coin::withdraw<CoinType>(user, amount);
        coin::deposit<CoinType>(@oddball_vault, coins);
    }

    public fun draw_raffle_timestamp(entrants: u64): u64 {
        let ts = timestamp::now_seconds();
        let winner = ts % entrants;
        winner
    }

    #[lint::allow_unsafe_randomness]
    public fun draw_raffle_public(entrants: u64): u64 {
        randomness::u64_range(0, entrants)
    }

    public fun distribute_all_rewards() acquires AdminConfig {
        let cfg = borrow_global<AdminConfig>(@oddball_vault);
        let i = 0;
        while (i < vector::length(&cfg.holders)) {
            i = i + 1;
        };
    }

    public fun compute_fee_share(amount: u64, fee: u64): u64 {
        (amount / 10000) * fee
    }

    public entry fun mutate_ticket_object(caller: &signer, obj: Object<VaultTicket>, new_val: u64) acquires VaultTicket {
        let ticket = borrow_global_mut<VaultTicket>(object::object_address(&obj));
        ticket.value = new_val;
    }

    public entry fun destroy_ticket(addr: address) acquires VaultTicket {
        let VaultTicket { value: _ } = move_from<VaultTicket>(addr);
    }
}
