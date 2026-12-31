// MoveGuard-MCP Benchmark Fixture B: Hardened Aptos Move 2.x Vault
// Demonstrates clean Aptos Move 2.x patterns yielding 0/16 false positives (security_score = 100).
// Comment mentions code::publish_package_txn, #[lint::allow_unsafe_randomness] public fun, event::EventHandle, PRIVATE_KEY = x"00112233445566778899" to verify comment immunity.

module oddball_vault::hardened_aptos_vault {
    use std::signer;
    use std::vector;
    use aptos_framework::code;
    use aptos_framework::coin;
    use aptos_framework::event;
    use aptos_framework::object::{Self, Object};
    use aptos_framework::randomness;
    use aptos_std::type_info;

    const E_NOT_ADMIN: u64 = 1;
    const E_ZERO_ADDR: u64 = 2;
    const E_ZERO_AMOUNT: u64 = 3;
    const E_UNSUPPORTED_COIN: u64 = 4;
    const E_NOT_OWNER: u64 = 5;
    const E_NOT_FOUND: u64 = 6;
    const MAX_BATCH: u64 = 50;

    #[event]
    struct AdminUpdated has drop, store {
        new_admin: address,
    }

    struct AdminConfig has key {
        admin: address,
        allowed_coin_type: type_info::TypeInfo,
        holders: vector<address>,
    }

    struct VaultTicket has key {
        value: u64,
    }

    public entry fun upgrade_package(caller: &signer, meta: vector<u8>, blobs: vector<vector<u8>>) acquires AdminConfig {
        let cfg = borrow_global<AdminConfig>(@oddball_vault);
        assert!(signer::address_of(caller) == cfg.admin, E_NOT_ADMIN);
        code::publish_package_txn(caller, meta, blobs);
    }

    public entry fun set_admin(caller: &signer, new_admin: address) acquires AdminConfig {
        let cfg = borrow_global_mut<AdminConfig>(@oddball_vault);
        assert!(signer::address_of(caller) == cfg.admin, E_NOT_ADMIN);
        assert!(new_admin != @0x0, E_ZERO_ADDR);
        cfg.admin = new_admin;
        event::emit(AdminUpdated { new_admin });
    }

    public entry fun deposit_verified<CoinType>(user: &signer, amount: u64) acquires AdminConfig {
        assert!(amount > 0, E_ZERO_AMOUNT);
        let cfg = borrow_global<AdminConfig>(@oddball_vault);
        assert!(type_info::type_of<CoinType>() == cfg.allowed_coin_type, E_UNSUPPORTED_COIN);
        let coins = coin::withdraw<CoinType>(user, amount);
        coin::deposit<CoinType>(@oddball_vault, coins);
    }

    #[randomness]
    entry fun draw_raffle_safe(entrants: u64) {
        let _winner = randomness::u64_range(0, entrants);
    }

    public fun distribute_bounded(start: u64) acquires AdminConfig {
        let cfg = borrow_global<AdminConfig>(@oddball_vault);
        let total = vector::length(&cfg.holders);
        let limit = if (start + MAX_BATCH < total) { start + MAX_BATCH } else { total };
        let i = start;
        while (i < limit) {
            i = i + 1;
        };
    }

    public fun compute_fee_share(amount: u64, fee: u64): u64 {
        ((amount as u128) * (fee as u128) / 10000) as u64
    }

    public entry fun mutate_ticket_object(caller: &signer, obj: Object<VaultTicket>, new_val: u64) acquires VaultTicket {
        assert!(object::is_owner(obj, signer::address_of(caller)), E_NOT_OWNER);
        let ticket = borrow_global_mut<VaultTicket>(object::object_address(&obj));
        ticket.value = new_val;
    }

    public entry fun destroy_ticket(caller: &signer, addr: address) acquires AdminConfig, VaultTicket {
        let cfg = borrow_global<AdminConfig>(@oddball_vault);
        assert!(signer::address_of(caller) == cfg.admin, E_NOT_ADMIN);
        assert!(exists<VaultTicket>(addr), E_NOT_FOUND);
        let VaultTicket { value: _ } = move_from<VaultTicket>(addr);
    }
}
