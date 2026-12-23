#![cfg_attr(not(test), no_std)]
#![deny(clippy::float_arithmetic)]
#![cfg_attr(not(test), deny(clippy::disallowed_macros))]

use credence_errors::ContractError;
use interfaces::governable::Governable;
use soroban_sdk::{
    contract, contractimpl, contracttype, panic_with_error, token, Address, Env, Symbol,
};

// ─── Constants ──────────────────────────────────────────────────────────────

/// Minimum bond duration in seconds (1 second).
pub const MIN_BOND_DURATION: u64 = 1;

/// Maximum bond duration in seconds (365 days = 31_536_000 seconds).
pub const MAX_BOND_DURATION: u64 = credence_math::SECONDS_PER_YEAR;

/// Maximum creation fee in basis points (1_000 bps = 10%).
pub const MAX_FEE_BPS: u32 = 1_000;

/// Fixed-point denominator for basis-point calculations.
const BPS_DENOMINATOR: i128 = 10_000;

/// Soroban's maximum entry TTL in ledgers (~1 year at the usual 5s cadence).
const STORAGE_TTL_EXTEND_TO: u32 = 6_312_000;
const STORAGE_TTL_THRESHOLD: u32 = STORAGE_TTL_EXTEND_TO / 2;

// ─── Storage Key ────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Token,
    Bond(Address),
    FeeConfig,
    PenaltyConfig,
    AccumulatedFees,
}

// ─── Configuration Types ────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct FeeConfig {
    treasury: Address,
    fee_bps: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct PenaltyConfig {
    /// Treasury that receives early-exit penalties.
    treasury: Address,
    /// Default early-exit penalty in basis points (0 = disabled).
    base_penalty_bps: u32,
}

// ─── Bond Type ──────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixedBond {
    pub owner: Address,
    /// Net bonded amount (after any creation fee deduction).
    pub amount: i128,
    /// Ledger timestamp at bond creation.
    pub bond_start: u64,
    /// Lock period in seconds.
    pub bond_duration: u64,
    /// Pre-computed expiry: `bond_start + bond_duration`.
    pub bond_expiry: u64,
    /// Early-exit penalty in basis points (0 = early exit disabled for this bond).
    pub penalty_bps: u32,
    /// `false` once withdrawn.
    pub active: bool,
}

// ─── Duration Validation ────────────────────────────────────────────────────

/// Validate that `duration` is within the allowed range and does not cause
/// timestamp overflow when added to the current ledger timestamp.
///
/// # Security — Two layers of protection
///
/// 1. **Bounds check**: `duration` must be in `[MIN_BOND_DURATION, MAX_BOND_DURATION]`.
/// 2. **Overflow check**: `now + duration` must not overflow `u64`. This is
///    critical at extreme ledger times (near `u64::MAX`) where even a
///    valid duration could cause expiry timestamp wraparound.
///
/// Returns the pre-computed `bond_expiry` on success.
fn validate_duration_and_expiry(e: &Env, duration: u64) -> u64 {
    if duration < MIN_BOND_DURATION {
        panic_with_error!(e, ContractError::InvalidBondDuration);
    }
    if duration > MAX_BOND_DURATION {
        panic_with_error!(e, ContractError::InvalidBondDuration);
    }

    let now = e.ledger().timestamp();
    now.checked_add(duration)
        .unwrap_or_else(|| panic_with_error!(e, ContractError::Overflow))
}

// ─── Validation Helpers ─────────────────────────────────────────────────────

fn require_positive_amount(e: &Env, amount: i128) {
    if amount <= 0 {
        panic_with_error!(e, ContractError::InvalidBondAmount);
    }
}

fn require_no_active_bond(e: &Env, owner: &Address) {
    if load_bond(e, owner).map(|bond| bond.active).unwrap_or(false) {
        panic_with_error!(e, ContractError::BondAlreadyExists);
    }
}

fn bump_instance_ttl(e: &Env) {
    e.storage()
        .instance()
        .extend_ttl(STORAGE_TTL_THRESHOLD, STORAGE_TTL_EXTEND_TO);
}

fn load_bond(e: &Env, owner: &Address) -> Option<FixedBond> {
    let key = DataKey::Bond(owner.clone());
    let bond = e.storage().persistent().get(&key);
    if bond.is_some() {
        e.storage()
            .persistent()
            .extend_ttl(&key, STORAGE_TTL_THRESHOLD, STORAGE_TTL_EXTEND_TO);
    }
    bond
}

fn save_bond(e: &Env, bond: &FixedBond) {
    let key = DataKey::Bond(bond.owner.clone());
    e.storage().persistent().set(&key, bond);
    e.storage()
        .persistent()
        .extend_ttl(&key, STORAGE_TTL_THRESHOLD, STORAGE_TTL_EXTEND_TO);
}

fn remove_bond(e: &Env, owner: &Address) {
    e.storage()
        .persistent()
        .remove(&DataKey::Bond(owner.clone()));
}

fn require_valid_penalty_bps(e: &Env, bps: u32) {
    if bps > BPS_DENOMINATOR as u32 {
        panic_with_error!(e, ContractError::InvalidPenaltyBps);
    }
}

fn require_valid_fee_bps(e: &Env, bps: u32) {
    if bps > MAX_FEE_BPS {
        panic_with_error!(e, ContractError::InvalidFeeBps);
    }
}

fn require_admin(e: &Env, caller: &Address) {
    credence_errors::require_admin!(e, caller, DataKey::Admin);
}

/// Load the token address from storage, panicking if not initialized.
fn load_token(e: &Env) -> Address {
    e.storage()
        .instance()
        .get(&DataKey::Token)
        .unwrap_or_else(|| panic_with_error!(e, ContractError::NotInitialized))
}

/// Transfer tokens into the contract from `from`. Panics if token not set.
fn transfer_in(e: &Env, from: &Address, amount: i128) {
    let token_addr = load_token(e);
    let token_client = token::Client::new(e, &token_addr);
    token_client.transfer(from, &e.current_contract_address(), &amount);
}

/// Transfer tokens out of the contract to `to`. Panics if token not set.
fn transfer_out(e: &Env, to: &Address, amount: i128) {
    let token_addr = load_token(e);
    let token_client = token::Client::new(e, &token_addr);
    token_client.transfer(&e.current_contract_address(), to, &amount);
}

// ─── Contract ───────────────────────────────────────────────────────────────

#[contract]
pub struct FixedDurationBond;

#[contractimpl]
impl FixedDurationBond {
    /// One-time setup. Stores admin and token. Panics if called again.
    pub fn initialize(e: Env, admin: Address, token: Address) {
        bump_instance_ttl(&e);
        if e.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(e, ContractError::AlreadyInitialized);
        }
        admin.require_auth();
        e.storage().instance().set(&DataKey::Admin, &admin);
        e.storage().instance().set(&DataKey::Token, &token);
        e.events()
            .publish((Symbol::new(&e, "initialized"),), (admin, token));
    }

    /// Set an optional bond-creation fee. 0 = disabled.
    pub fn set_fee_config(e: Env, admin: Address, treasury: Address, fee_bps: u32) {
        bump_instance_ttl(&e);
        require_admin(&e, &admin);
        require_valid_fee_bps(&e, fee_bps);
        e.storage()
            .instance()
            .set(&DataKey::FeeConfig, &FeeConfig { treasury, fee_bps });
        e.events()
            .publish((Symbol::new(&e, "fee_config_set"),), fee_bps);
    }

    /// Set the default early-exit penalty for bonds created after this call.
    /// `base_penalty_bps` = 0 disables early exit.
    /// `treasury` receives the penalty on early exit.
    pub fn set_penalty_config(e: Env, admin: Address, treasury: Address, base_penalty_bps: u32) {
        bump_instance_ttl(&e);
        require_admin(&e, &admin);
        require_valid_penalty_bps(&e, base_penalty_bps);
        e.storage().instance().set(
            &DataKey::PenaltyConfig,
            &PenaltyConfig {
                treasury,
                base_penalty_bps,
            },
        );
        e.events()
            .publish((Symbol::new(&e, "penalty_config_set"),), base_penalty_bps);
    }

    /// Transfer all accrued creation fees to `recipient`. Panics if no fees.
    pub fn collect_fees(e: Env, admin: Address, recipient: Address) -> i128 {
        bump_instance_ttl(&e);
        require_admin(&e, &admin);

        let fees: i128 = e
            .storage()
            .instance()
            .get(&DataKey::AccumulatedFees)
            .unwrap_or(0);
        if fees <= 0 {
            panic_with_error!(&e, ContractError::NoFeesToCollect);
        }

        // CEI: zero the accumulator first, then transfer.
        e.storage()
            .instance()
            .set(&DataKey::AccumulatedFees, &0_i128);
        transfer_out(&e, &recipient, fees);

        e.events().publish(
            (Symbol::new(&e, "fees_collected"),),
            (admin, recipient, fees),
        );
        fees
    }

    /// Lock `amount` USDC for `duration_secs`. One active bond per address.
    ///
    /// # CEI pattern
    ///
    /// 1. **Checks**: Validate inputs (amount, duration, no existing bond).
    /// 2. **Effects**: Compute bond state, update storage (accumulated fees).
    /// 3. **Interactions**: Transfer tokens from owner to contract.
    ///
    /// State changes happen before external calls so a re-entrant token cannot
    /// observe inconsistent state.
    pub fn create_bond(e: Env, owner: Address, amount: i128, duration_secs: u64) -> FixedBond {
        bump_instance_ttl(&e);
        owner.require_auth();
        require_positive_amount(&e, amount);
        require_no_active_bond(&e, &owner);

        // Validate duration and compute expiry with overflow protection.
        let bond_expiry = validate_duration_and_expiry(&e, duration_secs);
        let bond_start = e.ledger().timestamp();

        // Snapshot penalty config at creation time.
        let penalty_cfg: Option<PenaltyConfig> =
            e.storage().instance().get(&DataKey::PenaltyConfig);
        let penalty_bps = penalty_cfg
            .as_ref()
            .map(|c| c.base_penalty_bps)
            .unwrap_or(0);

        // Compute creation fee deduction.
        let fee_cfg: Option<FeeConfig> = e.storage().instance().get(&DataKey::FeeConfig);
        let (fee, net_amount) = if let Some(ref cfg) = fee_cfg {
            if cfg.fee_bps > 0 {
                let fee = amount
                    .checked_mul(cfg.fee_bps as i128)
                    .unwrap_or_else(|| panic_with_error!(e, ContractError::Overflow))
                    .checked_div(BPS_DENOMINATOR)
                    .unwrap_or_else(|| panic_with_error!(e, ContractError::Overflow));
                let net = amount - fee;
                (fee, net)
            } else {
                (0, amount)
            }
        } else {
            (0, amount)
        };
        require_positive_amount(&e, net_amount);

        // Effects: write state BEFORE external calls (CEI).
        if fee > 0 {
            let accumulated: i128 = e
                .storage()
                .instance()
                .get(&DataKey::AccumulatedFees)
                .unwrap_or(0);
            e.storage()
                .instance()
                .set(&DataKey::AccumulatedFees, &(accumulated + fee));
        }

        let bond = FixedBond {
            owner: owner.clone(),
            amount: net_amount,
            bond_start,
            bond_duration: duration_secs,
            bond_expiry,
            penalty_bps,
            active: true,
        };
        save_bond(&e, &bond);

        e.events().publish(
            (Symbol::new(&e, "bond_created"), owner.clone()),
            (net_amount, bond_expiry),
        );

        // Interactions: transfer tokens AFTER state is committed.
        transfer_in(&e, &owner, amount);

        bond
    }

    /// Withdraw full principal after lock period and remove the bond record.
    pub fn withdraw(e: Env, owner: Address) -> FixedBond {
        bump_instance_ttl(&e);
        owner.require_auth();
        let mut bond: FixedBond = load_bond(&e, &owner)
            .unwrap_or_else(|| panic_with_error!(e, ContractError::BondNotFound));

        if !bond.active {
            panic_with_error!(e, ContractError::BondNotActive);
        }

        let now = e.ledger().timestamp();
        if now < bond.bond_expiry {
            panic_with_error!(&e, ContractError::LockupNotExpired);
        }

        // CEI: deactivate bond before external transfer.
        bond.active = false;
        remove_bond(&e, &owner);

        let amount = bond.amount;
        transfer_out(&e, &owner, amount);

        e.events()
            .publish((Symbol::new(&e, "bond_withdrawn"), owner), amount);

        bond
    }

    /// Withdraw before lock period with penalty deducted and remove the bond record.
    pub fn withdraw_early(e: Env, owner: Address) -> FixedBond {
        bump_instance_ttl(&e);
        owner.require_auth();
        let mut bond: FixedBond = load_bond(&e, &owner)
            .unwrap_or_else(|| panic_with_error!(e, ContractError::BondNotFound));

        if !bond.active {
            panic_with_error!(e, ContractError::BondNotActive);
        }

        let now = e.ledger().timestamp();
        if now >= bond.bond_expiry {
            panic_with_error!(&e, ContractError::LockupAlreadyElapsed);
        }

        if bond.penalty_bps == 0 {
            panic_with_error!(&e, ContractError::EarlyExitConfigNotSet);
        }

        // Snapshot amounts before deactivating.
        let gross = bond.amount;
        let penalty = gross
            .checked_mul(bond.penalty_bps as i128)
            .unwrap_or_else(|| panic_with_error!(e, ContractError::Overflow))
            .checked_div(BPS_DENOMINATOR)
            .unwrap_or_else(|| panic_with_error!(e, ContractError::Overflow));
        let net_amount = gross
            .checked_sub(penalty)
            .unwrap_or_else(|| panic_with_error!(e, ContractError::Underflow));

        // Look up the penalty treasury from the PenaltyConfig.
        // (PenaltyConfig MUST be set if a bond has penalty_bps > 0.)
        let penalty_cfg: PenaltyConfig = e
            .storage()
            .instance()
            .get(&DataKey::PenaltyConfig)
            .expect("penalty config required for early exit penalty routing");

        // CEI: deactivate bond before external transfers.
        bond.active = false;
        remove_bond(&e, &owner);

        e.events().publish(
            (Symbol::new(&e, "bond_early_exit"), owner.clone()),
            (net_amount, penalty),
        );

        // Transfer net amount to owner.
        if net_amount > 0 {
            transfer_out(&e, &owner, net_amount);
        }
        // Transfer penalty to the penalty treasury.
        if penalty > 0 {
            transfer_out(&e, &penalty_cfg.treasury, penalty);
        }

        bond
    }

    // ── Queries ─────────────────────────────────────────────────────────────

    /// Return the bond state for `owner`. Panics if none exists.
    pub fn get_bond(e: Env, owner: Address) -> FixedBond {
        bump_instance_ttl(&e);
        load_bond(&e, &owner).unwrap_or_else(|| panic_with_error!(e, ContractError::BondNotFound))
    }

    /// True if the lock period has elapsed.
    pub fn is_matured(e: Env, owner: Address) -> bool {
        bump_instance_ttl(&e);
        let bond = load_bond(&e, &owner);
        match bond {
            Some(b) => e.ledger().timestamp() >= b.bond_expiry,
            None => false,
        }
    }

    /// Seconds until maturity; 0 if already matured or no bond exists.
    ///
    /// Uses `saturating_sub` — always safe even when `now > bond_expiry`.
    pub fn get_time_remaining(e: Env, owner: Address) -> u64 {
        bump_instance_ttl(&e);
        let bond = load_bond(&e, &owner);
        match bond {
            Some(b) => {
                let now = e.ledger().timestamp();
                b.bond_expiry.saturating_sub(now)
            }
            None => 0,
        }
    }

    /// Return the configured creation fee `(treasury, fee_bps)`, or `None` if unset.
    pub fn get_fee_config(e: Env) -> Option<(Address, u32)> {
        bump_instance_ttl(&e);
        e.storage()
            .instance()
            .get::<_, FeeConfig>(&DataKey::FeeConfig)
            .map(|cfg| (cfg.treasury, cfg.fee_bps))
    }

    /// Return the configured early-exit penalty `(treasury, base_penalty_bps)`, or `None` if unset.
    pub fn get_penalty_config(e: Env) -> Option<(Address, u32)> {
        bump_instance_ttl(&e);
        e.storage()
            .instance()
            .get::<_, PenaltyConfig>(&DataKey::PenaltyConfig)
            .map(|cfg| (cfg.treasury, cfg.base_penalty_bps))
    }

    pub fn transfer_admin(e: Env, new_admin: Address) {
        bump_instance_ttl(&e);
        let admin: Address = e
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(&e, ContractError::NotInitialized));
        admin.require_auth();

        e.storage().instance().set(&DataKey::Admin, &new_admin);

        e.events().publish(
            (soroban_sdk::Symbol::new(&e, "admin_transferred"),),
            (admin, new_admin),
        );
    }
}

#[contractimpl]
impl interfaces::governable::Governable for FixedDurationBond {
    fn get_admin(e: Env) -> Address {
        bump_instance_ttl(&e);
        e.storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(&e, ContractError::NotInitialized))
    }

    fn set_admin(e: Env, new_admin: Address) {
        bump_instance_ttl(&e);
        Self::transfer_admin(e, new_admin);
    }
}

// ─── Mock Stellar Asset for Tests ───────────────────────────────────────────

#[cfg(test)]
#[contract]
pub struct MockStellarAsset;

#[cfg(test)]
#[contractimpl]
impl MockStellarAsset {
    pub fn decimals(_e: Env) -> u32 {
        6 // USDC standard
    }
    pub fn symbol(e: Env) -> soroban_sdk::String {
        soroban_sdk::String::from_str(&e, "USDC")
    }
    pub fn balance(e: Env, id: Address) -> i128 {
        e.storage()
            .instance()
            .get(&id)
            .unwrap_or(10_000_000_000_000_000_000_i128)
    }
    pub fn transfer(e: Env, from: Address, to: Address, amount: i128) {
        let from_bal = Self::balance(e.clone(), from.clone());
        let to_bal = Self::balance(e.clone(), to.clone());
        e.storage().instance().set(&from, &(from_bal - amount));
        e.storage().instance().set(&to, &(to_bal + amount));
    }
    pub fn transfer_from(e: Env, _spender: Address, from: Address, to: Address, amount: i128) {
        Self::transfer(e, from, to, amount);
    }
    pub fn allowance(_e: Env, _from: Address, _spender: Address) -> i128 {
        i128::MAX
    }
    pub fn approve(_e: Env, _from: Address, _spender: Address, _amount: i128, _expiration: u32) {}
    pub fn mint(e: Env, to: Address, amount: i128) {
        let current = Self::balance(e.clone(), to.clone());
        e.storage().instance().set(&to, &(current + amount));
    }
    pub fn set_authorized(_e: Env, _id: Address, _auth: bool) {}
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use soroban_sdk::testutils::{
        storage::{Instance as _, Persistent as _},
        Address as _, Ledger, MockAuth, MockAuthInvoke,
    };
    use soroban_sdk::{token::StellarAssetClient, IntoVal};

    const BOND_TTL_THRESHOLD: u32 = STORAGE_TTL_THRESHOLD;

    /// Helper: set the ledger timestamp to an absolute value.
    fn set_timestamp(e: &Env, ts: u64) {
        e.ledger().with_mut(|li| li.timestamp = ts);
    }

    /// Helper: create a test environment with:
    ///  - contract deployed and initialized
    ///  - mock SAC token deployed accordingly
    ///  - fee config set (0 bps by default)
    ///  - penalty config NOT set (call `set_penalty_config` afterward)
    fn setup<'a>() -> (Env, Address, Address, FixedDurationBondClient<'a>) {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);

        // Deploy a mock SAC token. The mock returns a huge default balance
        // for any un-minted address, so token transfers always succeed.
        let token_addr = e.register(MockStellarAsset, ());

        client.initialize(&admin, &token_addr);

        // Fee config with 0 bps (no creation fee).
        let treasury = Address::generate(&e);
        client.set_fee_config(&admin, &treasury, &0_u32);

        (e, admin, token_addr, client)
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Duration Bounds Validation Tests
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    fn test_duration_at_minimum_bound() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &1000_i128, &MIN_BOND_DURATION);
        assert_eq!(bond.bond_duration, MIN_BOND_DURATION);
        assert!(bond.active);
        assert_eq!(
            bond.bond_expiry,
            bond.bond_start.checked_add(MIN_BOND_DURATION).unwrap()
        );
    }

    #[test]
    fn test_duration_at_maximum_bound() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &1000_i128, &MAX_BOND_DURATION);
        assert_eq!(bond.bond_duration, MAX_BOND_DURATION);
        assert!(bond.active);
        assert_eq!(
            bond.bond_expiry,
            bond.bond_start.checked_add(MAX_BOND_DURATION).unwrap()
        );
    }

    #[test]
    fn test_duration_at_one_day() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        let one_day: u64 = 86_400;
        let bond = client.create_bond(&owner, &1000_i128, &one_day);
        assert_eq!(bond.bond_duration, one_day);
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #216)")]
    fn test_duration_zero_rejected() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &0_u64);
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #216)")]
    fn test_duration_above_max_rejected() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &(MAX_BOND_DURATION + 1));
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #216)")]
    fn test_duration_well_above_max_rejected() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &(10 * 365 * 86_400));
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Overflow-Safe Timestamp Arithmetic Tests
    // ═══════════════════════════════════════════════════════════════════════════

    /// At epoch zero (default), a valid duration should compute the correct expiry.
    #[test]
    fn test_expiry_at_epoch_zero() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &1000_i128, &86_400_u64);
        assert_eq!(bond.bond_start, 0);
        assert_eq!(bond.bond_expiry, 86_400);
    }

    /// Near u64::MAX: a duration that causes overflow should be rejected.
    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #700)")]
    fn test_overflow_near_u64_max() {
        let e = Env::default();
        e.mock_all_auths();

        set_timestamp(&e, u64::MAX - 10);

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        client.initialize(&admin, &token_addr);

        let owner = Address::generate(&e);
        // (u64::MAX - 10) + 11 = u64::MAX + 1 = overflow
        client.create_bond(&owner, &1000_i128, &11_u64);
    }

    /// At u64::MAX, even MIN_BOND_DURATION (1) overflows.
    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #700)")]
    fn test_overflow_at_u64_max() {
        let e = Env::default();
        e.mock_all_auths();

        set_timestamp(&e, u64::MAX);

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        client.initialize(&admin, &token_addr);

        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &MIN_BOND_DURATION);
    }

    /// At `u64::MAX - MAX_BOND_DURATION`, a max-duration bond should succeed
    /// (expiry == u64::MAX exactly).
    #[test]
    fn test_max_duration_at_overflow_boundary() {
        let e = Env::default();
        e.mock_all_auths();

        let boundary_ts = u64::MAX - MAX_BOND_DURATION;
        set_timestamp(&e, boundary_ts);

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        client.initialize(&admin, &token_addr);

        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &1000_i128, &MAX_BOND_DURATION);
        assert_eq!(bond.bond_expiry, u64::MAX);
        assert!(bond.active);
    }

    /// MAX_BOND_DURATION + 1 is rejected by bounds check (before overflow check).
    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #216)")]
    fn test_max_duration_plus_one_at_boundary_rejected() {
        let e = Env::default();
        e.mock_all_auths();

        let boundary_ts = u64::MAX - MAX_BOND_DURATION;
        set_timestamp(&e, boundary_ts);

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        client.initialize(&admin, &token_addr);

        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &(MAX_BOND_DURATION + 1));
    }

    /// At the overflow boundary, a sub-max duration still works.
    #[test]
    fn test_sub_max_duration_at_boundary() {
        let e = Env::default();
        e.mock_all_auths();

        let boundary_ts = u64::MAX - MAX_BOND_DURATION;
        set_timestamp(&e, boundary_ts);

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        client.initialize(&admin, &token_addr);

        let owner = Address::generate(&e);
        let d = MAX_BOND_DURATION - 1;
        let bond = client.create_bond(&owner, &1000_i128, &d);
        assert_eq!(bond.bond_duration, d);
        assert_eq!(bond.bond_expiry, boundary_ts + d);
        assert!(bond.active);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Withdraw / Maturity / Time-Remaining Tests
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #204)")]
    fn test_withdraw_before_expiry_panics() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);
        // No time advancement — withdraw should fail.
        client.withdraw(&owner);
    }

    #[test]
    fn test_withdraw_after_expiry_succeeds() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);

        set_timestamp(&e, 86_401);

        let bond = client.withdraw(&owner);
        assert!(!bond.active);
        assert_eq!(bond.amount, 1000);
    }

    #[test]
    fn test_is_matured_before_expiry() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);
        assert!(!client.is_matured(&owner));
    }

    #[test]
    fn test_is_matured_after_expiry() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);

        set_timestamp(&e, 86_401);
        assert!(client.is_matured(&owner));
    }

    #[test]
    fn test_get_time_remaining_positive() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);

        set_timestamp(&e, 43_200); // Halfway.
        let remaining = client.get_time_remaining(&owner);
        assert_eq!(remaining, 43_200);
    }

    #[test]
    fn test_get_time_remaining_zero_after_expiry() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);

        set_timestamp(&e, 200_000);
        let remaining = client.get_time_remaining(&owner);
        assert_eq!(remaining, 0);
    }

    #[test]
    fn test_get_time_remaining_no_bond_returns_zero() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        let remaining = client.get_time_remaining(&owner);
        assert_eq!(remaining, 0);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Amount / General Validation
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #214)")]
    fn test_amount_zero_rejected() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &0_i128, &86_400_u64);
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #214)")]
    fn test_amount_negative_rejected() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &(-1000_i128), &86_400_u64);
    }

    #[test]
    fn test_create_bond_happy_path() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &5000_i128, &86_400_u64);
        assert!(bond.active);
        assert_eq!(bond.amount, 5000);
        assert_eq!(bond.bond_duration, 86_400);
        assert_eq!(bond.bond_expiry, bond.bond_start + 86_400);
        assert_eq!(bond.owner, owner);
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #218)")]
    fn test_duplicate_bond_rejected() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &5000_i128, &86_400_u64);
        client.create_bond(&owner, &5000_i128, &86_400_u64);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Creation Fee Tests
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    fn test_creation_fee_deducted() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());

        let token_admin = StellarAssetClient::new(&e, &token_addr);
        let treasury = Address::generate(&e);
        let owner = Address::generate(&e);
        token_admin.set_authorized(&owner, &true);
        token_admin.mint(&owner, &1_000_000_000_i128);

        client.initialize(&admin, &token_addr);

        // 5% creation fee (500 bps).
        client.set_fee_config(&admin, &treasury, &500_u32);

        let bond = client.create_bond(&owner, &100_000_i128, &86_400_u64);
        // 5% of 100_000 = 5_000 fee, net = 95_000.
        assert_eq!(bond.amount, 95_000);
        assert!(bond.active);
    }

    #[test]
    fn test_creation_fee_zero_bps() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());

        let token_admin = StellarAssetClient::new(&e, &token_addr);
        let treasury = Address::generate(&e);
        let owner = Address::generate(&e);
        token_admin.set_authorized(&owner, &true);
        token_admin.mint(&owner, &1_000_000_000_i128);

        client.initialize(&admin, &token_addr);
        client.set_fee_config(&admin, &treasury, &0_u32);

        let bond = client.create_bond(&owner, &100_000_i128, &86_400_u64);
        assert_eq!(bond.amount, 100_000); // No fee deduction.
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Early Exit Tests
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #210)")]
    fn test_early_exit_without_penalty_panics() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        // No penalty config set — penalty_bps defaults to 0.
        client.create_bond(&owner, &1000_i128, &86_400_u64);
        client.withdraw_early(&owner);
    }

    #[test]
    fn test_early_exit_with_penalty_succeeds() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());

        let token_admin = StellarAssetClient::new(&e, &token_addr);
        let treasury = Address::generate(&e);
        let penalty_treasury = Address::generate(&e);
        let owner = Address::generate(&e);
        token_admin.set_authorized(&owner, &true);
        token_admin.mint(&owner, &1_000_000_000_i128);

        client.initialize(&admin, &token_addr);
        client.set_fee_config(&admin, &treasury, &0_u32);
        // 10% penalty.
        client.set_penalty_config(&admin, &penalty_treasury, &1_000_u32);

        let bond = client.create_bond(&owner, &1000_i128, &86_400_u64);
        assert_eq!(bond.penalty_bps, 1_000);

        let result = client.withdraw_early(&owner);
        assert!(!result.active);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Admin Guard Tests
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #100)")]
    fn test_non_admin_cannot_set_penalty_config() {
        let (e, _admin, _token, client) = setup();
        let impostor = Address::generate(&e);
        let treasury = Address::generate(&e);
        client.set_penalty_config(&impostor, &treasury, &100_u32);
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #2)")]
    fn test_double_initialize_panics() {
        let (_e, admin, token, client) = setup();
        client.initialize(&admin, &token);
    }

    #[test]
    fn test_get_bond_returns_correct_data() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        let created = client.create_bond(&owner, &10_000_i128, &(30 * 86_400_u64));
        let retrieved = client.get_bond(&owner);
        assert_eq!(retrieved.owner, created.owner);
        assert_eq!(retrieved.amount, created.amount);
        assert_eq!(retrieved.bond_expiry, created.bond_expiry);
        assert!(retrieved.active);
    }

    #[test]
    fn bond_stored_in_persistent() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);
        let key = DataKey::Bond(owner);
        let contract_id = client.address.clone();
        e.as_contract(&contract_id, || {
            assert!(e.storage().persistent().has(&key));
            assert!(!e.storage().instance().has(&key));
        });
    }

    #[test]
    fn bond_ttl_extended_on_access() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);
        let key = DataKey::Bond(owner.clone());
        let contract_id = client.address.clone();
        e.ledger()
            .with_mut(|li| li.sequence_number = STORAGE_TTL_EXTEND_TO - 1);
        client.get_bond(&owner);
        let ttl = e.as_contract(&contract_id, || e.storage().persistent().get_ttl(&key));
        assert!(ttl >= BOND_TTL_THRESHOLD);
    }

    #[test]
    fn instance_ttl_extended() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        let contract_id = client.address.clone();
        e.ledger()
            .with_mut(|li| li.sequence_number = STORAGE_TTL_EXTEND_TO - 1);
        client.get_time_remaining(&owner);
        let ttl = e.as_contract(&contract_id, || e.storage().instance().get_ttl());
        assert!(ttl >= STORAGE_TTL_THRESHOLD);
    }

    #[test]
    fn get_bond_cost_scales_sublinearly_with_bond_count() {
        fn measured_cost(owner_count: u32) -> u64 {
            let (e, _admin, _token, client) = setup();
            let mut first_owner = None;
            for _ in 0..owner_count {
                let owner = Address::generate(&e);
                if first_owner.is_none() {
                    first_owner = Some(owner.clone());
                }
                client.create_bond(&owner, &1_i128, &MIN_BOND_DURATION);
            }
            e.cost_estimate().budget().reset_default();
            client.get_bond(&first_owner.unwrap());
            e.cost_estimate().budget().cpu_instruction_cost()
        }

        let one_bond_cost = measured_cost(1);
        let many_bonds_cost = measured_cost(300);
        assert!(
            many_bonds_cost <= one_bond_cost * 2,
            "get_bond CPU cost grew superlinearly from {one_bond_cost} to {many_bonds_cost}"
        );
    }

    #[test]
    fn withdrawn_bond_record_is_removed() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &MIN_BOND_DURATION);
        set_timestamp(&e, MIN_BOND_DURATION);
        client.withdraw(&owner);
        let key = DataKey::Bond(owner);
        let contract_id = client.address.clone();
        e.as_contract(&contract_id, || {
            assert!(!e.storage().persistent().has(&key))
        });
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Collect Fees Tests
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    fn test_collect_fees_transfers_and_zeros() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        let treasury = Address::generate(&e);
        let collector = Address::generate(&e);

        let token_admin = StellarAssetClient::new(&e, &token_addr);
        let owner = Address::generate(&e);
        token_admin.set_authorized(&owner, &true);
        token_admin.mint(&owner, &1_000_000_000_i128);

        client.initialize(&admin, &token_addr);

        // 1% creation fee (100 bps).
        client.set_fee_config(&admin, &treasury, &100_u32);

        // Create bond: fee = 1% of 100_000 = 1_000.
        client.create_bond(&owner, &100_000_i128, &86_400_u64);

        let collected = client.collect_fees(&admin, &collector);
        assert_eq!(collected, 1_000);
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #240)")]
    fn test_collect_fees_panics_when_no_fees() {
        let (e, admin, _token, client) = setup();
        let collector = Address::generate(&e);
        client.collect_fees(&admin, &collector);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Boundary: exact expiry timestamp
    // ═══════════════════════════════════════════════════════════════════════════

    /// Withdrawing exactly at `bond_expiry` must succeed (now == expiry).
    #[test]
    fn test_withdraw_exactly_at_expiry() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &1000_i128, &86_400_u64);

        set_timestamp(&e, bond.bond_expiry);
        assert!(client.is_matured(&owner));
        assert_eq!(client.get_time_remaining(&owner), 0);

        let withdrawn = client.withdraw(&owner);
        assert!(!withdrawn.active);
        assert_eq!(withdrawn.amount, 1000);
    }

    /// Early exit exactly at `bond_expiry` must be rejected (must use withdraw).
    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #241)")]
    fn test_early_exit_exactly_at_expiry_rejected() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        let treasury = Address::generate(&e);
        let penalty_treasury = Address::generate(&e);

        client.initialize(&admin, &token_addr);
        client.set_fee_config(&admin, &treasury, &0_u32);
        client.set_penalty_config(&admin, &penalty_treasury, &1_000_u32);

        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &1000_i128, &86_400_u64);

        set_timestamp(&e, bond.bond_expiry);
        client.withdraw_early(&owner);
    }

    /// Early exit one second before expiry must succeed.
    #[test]
    fn test_early_exit_one_second_before_expiry() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        let treasury = Address::generate(&e);
        let penalty_treasury = Address::generate(&e);

        client.initialize(&admin, &token_addr);
        client.set_fee_config(&admin, &treasury, &0_u32);
        client.set_penalty_config(&admin, &penalty_treasury, &1_000_u32);

        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &1000_i128, &86_400_u64);

        set_timestamp(&e, bond.bond_expiry - 1);
        assert!(!client.is_matured(&owner));
        assert_eq!(client.get_time_remaining(&owner), 1);

        let result = client.withdraw_early(&owner);
        assert!(!result.active);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Recovery: inactive bond cannot be withdrawn twice
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #200)")]
    fn test_double_withdraw_rejected() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);

        set_timestamp(&e, 86_401);
        client.withdraw(&owner);
        // Second withdraw must fail because bond is inactive.
        client.withdraw(&owner);
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #200)")]
    fn test_withdraw_early_after_withdraw_rejected() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        let treasury = Address::generate(&e);
        let penalty_treasury = Address::generate(&e);

        client.initialize(&admin, &token_addr);
        client.set_fee_config(&admin, &treasury, &0_u32);
        client.set_penalty_config(&admin, &penalty_treasury, &1_000_u32);

        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);

        set_timestamp(&e, 86_401);
        client.withdraw(&owner);
        // Early exit after full withdraw must fail.
        client.withdraw_early(&owner);
    }

    /// After a bond is withdrawn (inactive), a new bond can be created by the
    /// same owner — recovery path for re-bonding.
    #[test]
    fn test_rebond_after_withdraw() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);

        set_timestamp(&e, 86_401);
        client.withdraw(&owner);

        // Same owner can create a fresh bond.
        let bond2 = client.create_bond(&owner, &2000_i128, &86_400_u64);
        assert!(bond2.active);
        assert_eq!(bond2.amount, 2000);
        assert_eq!(bond2.bond_start, 86_401);
        assert_eq!(bond2.bond_expiry, 86_401 + 86_400);
    }

    /// After early exit (inactive), a new bond can be created by the same owner.
    #[test]
    fn test_rebond_after_early_exit() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        let treasury = Address::generate(&e);
        let penalty_treasury = Address::generate(&e);

        client.initialize(&admin, &token_addr);
        client.set_fee_config(&admin, &treasury, &0_u32);
        client.set_penalty_config(&admin, &penalty_treasury, &1_000_u32);

        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);

        set_timestamp(&e, 100);
        client.withdraw_early(&owner);

        let bond2 = client.create_bond(&owner, &5000_i128, &86_400_u64);
        assert!(bond2.active);
        assert_eq!(bond2.amount, 5000);
        assert_eq!(bond2.bond_start, 100);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Recovery: get_bond on nonexistent owner
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #200)")]
    fn test_get_bond_missing_panics() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.get_bond(&owner);
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #200)")]
    fn test_withdraw_missing_bond_panics() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.withdraw(&owner);
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #200)")]
    fn test_withdraw_early_missing_bond_panics() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.withdraw_early(&owner);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Boundary: penalty bps limits
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    fn test_penalty_bps_at_max_allowed() {
        let (e, admin, _token, client) = setup();
        let treasury = Address::generate(&e);
        // 10_000 bps = 100% is the maximum allowed.
        client.set_penalty_config(&admin, &treasury, &10_000_u32);
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #211)")]
    fn test_penalty_bps_above_max_rejected() {
        let (e, admin, _token, client) = setup();
        let treasury = Address::generate(&e);
        client.set_penalty_config(&admin, &treasury, &10_001_u32);
    }

    #[test]
    fn test_fee_bps_at_max_allowed() {
        let (e, admin, _token, client) = setup();
        let treasury = Address::generate(&e);
        client.set_fee_config(&admin, &treasury, &MAX_FEE_BPS);
        assert_eq!(client.get_fee_config(), Some((treasury, MAX_FEE_BPS)));

        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &1_000_i128, &86_400_u64);
        assert_eq!(bond.amount, 900);
    }

    #[test]
    fn test_fee_bps_one_above_max_rejected_with_invalid_fee_bps() {
        let (e, admin, _token, client) = setup();
        let treasury = Address::generate(&e);
        let err = client
            .try_set_fee_config(&admin, &treasury, &(MAX_FEE_BPS + 1))
            .unwrap_err()
            .unwrap();
        assert_eq!(
            err,
            soroban_sdk::Error::from_contract_error(ContractError::InvalidFeeBps as u32)
        );
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #253)")]
    fn test_fee_bps_above_max_rejected() {
        let (e, admin, _token, client) = setup();
        let treasury = Address::generate(&e);
        client.set_fee_config(&admin, &treasury, &10_001_u32);
    }

    /// A legacy stored 100% fee config must not create a zero-net bond or write
    /// fee/bond state before rejecting.
    #[test]
    fn test_zero_net_bond_rejected_before_state_write() {
        let (e, _admin, _token, client) = setup();
        let treasury = Address::generate(&e);
        let owner = Address::generate(&e);
        let contract_id = client.address.clone();
        e.as_contract(&contract_id, || {
            e.storage().instance().set(
                &DataKey::FeeConfig,
                &FeeConfig {
                    treasury: treasury.clone(),
                    fee_bps: 10_000,
                },
            );
        });

        let err = client
            .try_create_bond(&owner, &1_i128, &86_400_u64)
            .unwrap_err()
            .unwrap();
        assert_eq!(
            err,
            soroban_sdk::Error::from_contract_error(ContractError::InvalidBondAmount as u32)
        );

        e.as_contract(&contract_id, || {
            assert!(!e.storage().persistent().has(&DataKey::Bond(owner.clone())));
            assert!(!e.storage().instance().has(&DataKey::AccumulatedFees));
        });
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Boundary: amount = 1 (smallest positive)
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    fn test_amount_one_accepted() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &1_i128, &86_400_u64);
        assert_eq!(bond.amount, 1);
        assert!(bond.active);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Boundary: fee rounding (floor division)
    // ═══════════════════════════════════════════════════════════════════════════

    /// Fee rounds down: 1 bps of 1 = 0 fee, net = 1.
    #[test]
    fn test_fee_rounds_down_to_zero() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        let treasury = Address::generate(&e);

        client.initialize(&admin, &token_addr);
        client.set_fee_config(&admin, &treasury, &1_u32);

        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &1_i128, &86_400_u64);
        // 1 * 1 / 10_000 = 0 fee.
        assert_eq!(bond.amount, 1);
    }

    /// Fee rounding: 1 bps of 9_999 = 0 (floor), net = 9_999.
    #[test]
    fn test_fee_rounding_floor() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        let treasury = Address::generate(&e);

        client.initialize(&admin, &token_addr);
        client.set_fee_config(&admin, &treasury, &1_u32);

        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &9_999_i128, &86_400_u64);
        // 9_999 * 1 / 10_000 = 0 (floor).
        assert_eq!(bond.amount, 9_999);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Boundary: penalty rounding
    // ═══════════════════════════════════════════════════════════════════════════

    /// Penalty rounds down: 1 bps of 1 = 0 penalty, net = 1.
    #[test]
    fn test_penalty_rounds_down_to_zero() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        let treasury = Address::generate(&e);
        let penalty_treasury = Address::generate(&e);

        client.initialize(&admin, &token_addr);
        client.set_fee_config(&admin, &treasury, &0_u32);
        client.set_penalty_config(&admin, &penalty_treasury, &1_u32);

        let owner = Address::generate(&e);
        client.create_bond(&owner, &1_i128, &86_400_u64);

        set_timestamp(&e, 100);
        let result = client.withdraw_early(&owner);
        assert!(!result.active);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Recovery: penalty config removed after bond creation
    // ═══════════════════════════════════════════════════════════════════════════

    /// A bond snapshots `penalty_bps` at creation. If the config is later
    /// changed, the bond retains its original penalty. Early exit must still
    /// route the penalty to the *current* penalty treasury.
    #[test]
    fn test_penalty_snapshot_retained_after_config_change() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        let treasury = Address::generate(&e);
        let penalty_treasury_a = Address::generate(&e);
        let penalty_treasury_b = Address::generate(&e);

        client.initialize(&admin, &token_addr);
        client.set_fee_config(&admin, &treasury, &0_u32);
        client.set_penalty_config(&admin, &penalty_treasury_a, &1_000_u32);

        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &1000_i128, &86_400_u64);
        assert_eq!(bond.penalty_bps, 1_000);

        // Admin changes penalty config after bond creation.
        client.set_penalty_config(&admin, &penalty_treasury_b, &500_u32);

        // Bond still has its original penalty_bps snapshot.
        let fetched = client.get_bond(&owner);
        assert_eq!(fetched.penalty_bps, 1_000);

        set_timestamp(&e, 100);
        let result = client.withdraw_early(&owner);
        assert!(!result.active);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Recovery: collect_fees after multiple bonds
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    fn test_collect_fees_accumulates_across_bonds() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        let treasury = Address::generate(&e);
        let collector = Address::generate(&e);

        client.initialize(&admin, &token_addr);
        // 1% fee.
        client.set_fee_config(&admin, &treasury, &100_u32);

        let owner_a = Address::generate(&e);
        let owner_b = Address::generate(&e);
        client.create_bond(&owner_a, &100_000_i128, &86_400_u64);
        client.create_bond(&owner_b, &200_000_i128, &86_400_u64);

        // Total fees = 1_000 + 2_000 = 3_000.
        let collected = client.collect_fees(&admin, &collector);
        assert_eq!(collected, 3_000);

        // Second collect must fail (accumulator zeroed).
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.collect_fees(&admin, &collector);
        }));
        assert!(result.is_err());
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Recovery: initialize guards
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #1)")]
    fn test_create_bond_before_initialize_panics() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let owner = Address::generate(&e);
        // No initialize call — token is not set.
        client.create_bond(&owner, &1000_i128, &86_400_u64);
    }

    #[test]
    #[should_panic(expected = "HostError: Error(Contract, #1)")]
    fn test_get_admin_before_initialize_panics() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);
        client.get_admin();
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Admin transfer
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    fn test_transfer_admin_updates_admin() {
        let (e, admin, _token, client) = setup();
        let new_admin = Address::generate(&e);
        client.transfer_admin(&new_admin);
        assert_eq!(client.get_admin(), new_admin);
        // Old admin no longer authorized.
        let treasury = Address::generate(&e);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.set_penalty_config(&admin, &treasury, &100_u32);
        }));
        assert!(result.is_err());
    }

    #[test]
    fn test_set_admin_via_governable() {
        let (e, _admin, _token, client) = setup();
        let new_admin = Address::generate(&e);
        client.set_admin(&new_admin);
        assert_eq!(client.get_admin(), new_admin);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Regression: get_time_remaining saturates at 0
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    fn test_get_time_remaining_saturates_far_past_expiry() {
        let (e, _admin, _token, client) = setup();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &1000_i128, &86_400_u64);

        // Advance far past expiry.
        set_timestamp(&e, u64::MAX - 1);
        assert_eq!(client.get_time_remaining(&owner), 0);
        assert!(client.is_matured(&owner));
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Regression: withdraw does not affect other owners' bonds
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    fn test_withdraw_isolated_per_owner() {
        let (e, _admin, _token, client) = setup();
        let owner_a = Address::generate(&e);
        let owner_b = Address::generate(&e);

        client.create_bond(&owner_a, &1000_i128, &86_400_u64);
        client.create_bond(&owner_b, &2000_i128, &86_400_u64);

        set_timestamp(&e, 86_401);
        client.withdraw(&owner_a);

        // Owner B's bond is unaffected.
        let bond_b = client.get_bond(&owner_b);
        assert!(bond_b.active);
        assert_eq!(bond_b.amount, 2000);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Regression: fee config change does not affect existing bonds
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    fn test_fee_config_change_does_not_affect_existing_bond() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        let treasury = Address::generate(&e);

        client.initialize(&admin, &token_addr);
        client.set_fee_config(&admin, &treasury, &100_u32);

        let owner = Address::generate(&e);
        let bond = client.create_bond(&owner, &100_000_i128, &86_400_u64);
        assert_eq!(bond.amount, 99_000); // 1% fee.

        // Change fee to 10% — existing bond should be unaffected.
        client.set_fee_config(&admin, &treasury, &1_000_u32);

        let fetched = client.get_bond(&owner);
        assert_eq!(fetched.amount, 99_000);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Admin auth: strict single-auth coverage
    // ═══════════════════════════════════════════════════════════════════════════

    /// Each admin setter records exactly one authorization for the admin per
    /// invocation. Auth is provided through `mock_auths` (not `mock_all_auths`)
    /// with a single explicit entry per call: a second `require_auth` in the
    /// same frame would consume a second entry and fail with
    /// `Error(Auth, ExistingValue)`.
    #[test]
    fn admin_setters_work_with_strict_auth() {
        let e = Env::default();
        e.mock_all_auths();

        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);

        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        client.initialize(&admin, &token_addr);

        // set_fee_config: one explicit auth entry for the admin.
        let treasury = Address::generate(&e);
        e.mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "set_fee_config",
                args: (admin.clone(), treasury.clone(), 100_u32).into_val(&e),
                sub_invokes: &[],
            },
        }]);
        client.set_fee_config(&admin, &treasury, &100_u32);
        let auths = e.auths();
        assert_eq!(auths.len(), 1);
        assert_eq!(auths[0].0, admin);

        // set_penalty_config: one explicit auth entry for the admin.
        let penalty_treasury = Address::generate(&e);
        e.mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "set_penalty_config",
                args: (admin.clone(), penalty_treasury.clone(), 1_000_u32).into_val(&e),
                sub_invokes: &[],
            },
        }]);
        client.set_penalty_config(&admin, &penalty_treasury, &1_000_u32);
        let auths = e.auths();
        assert_eq!(auths.len(), 1);
        assert_eq!(auths[0].0, admin);

        // Seed accumulated fees (setup only), then collect with one explicit
        // auth entry for the admin.
        e.mock_all_auths();
        let owner = Address::generate(&e);
        client.create_bond(&owner, &100_000_i128, &86_400_u64);

        let collector = Address::generate(&e);
        e.mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "collect_fees",
                args: (admin.clone(), collector.clone()).into_val(&e),
                sub_invokes: &[],
            },
        }]);
        let collected = client.collect_fees(&admin, &collector);
        assert_eq!(collected, 1_000);
        let auths = e.auths();
        assert_eq!(auths.len(), 1);
        assert_eq!(auths[0].0, admin);
    }

    /// A non-admin caller is rejected with `NotAdmin`.
    #[test]
    fn non_admin_setter_rejected() {
        let (e, _admin, _token, client) = setup();
        let stranger = Address::generate(&e);
        let treasury = Address::generate(&e);

        let err = client
            .try_set_fee_config(&stranger, &treasury, &100_u32)
            .unwrap_err()
            .unwrap();
        assert_eq!(
            err,
            soroban_sdk::Error::from_contract_error(ContractError::NotAdmin as u32)
        );
    }

    /// `set_admin`/`get_admin` round-trip through the Governable impl.
    #[test]
    fn governable_roundtrip() {
        let (e, _admin, _token, client) = setup();
        let new_admin = Address::generate(&e);

        client.set_admin(&new_admin);
        assert_eq!(client.get_admin(), new_admin);
    }

    /// `get_fee_config` returns `None` before configuration and reflects updates after `set_fee_config`.
    #[test]
    fn test_get_fee_config_unset_and_set() {
        let e = Env::default();
        e.mock_all_auths();
        let contract_id = e.register(FixedDurationBond, ());
        let client = FixedDurationBondClient::new(&e, &contract_id);
        let admin = Address::generate(&e);
        let token_addr = e.register(MockStellarAsset, ());
        client.initialize(&admin, &token_addr);

        assert_eq!(client.get_fee_config(), None);

        let treasury_1 = Address::generate(&e);
        client.set_fee_config(&admin, &treasury_1, &250_u32);
        assert_eq!(client.get_fee_config(), Some((treasury_1, 250_u32)));

        let treasury_2 = Address::generate(&e);
        client.set_fee_config(&admin, &treasury_2, &0_u32);
        assert_eq!(client.get_fee_config(), Some((treasury_2, 0_u32)));
    }

    /// `get_penalty_config` returns `None` before configuration and reflects updates after `set_penalty_config`.
    #[test]
    fn test_get_penalty_config_unset_and_set() {
        let (e, admin, _token, client) = setup();
        assert_eq!(client.get_penalty_config(), None);

        let treasury_1 = Address::generate(&e);
        client.set_penalty_config(&admin, &treasury_1, &1_000_u32);
        assert_eq!(client.get_penalty_config(), Some((treasury_1, 1_000_u32)));

        let treasury_2 = Address::generate(&e);
        client.set_penalty_config(&admin, &treasury_2, &0_u32);
        assert_eq!(client.get_penalty_config(), Some((treasury_2, 0_u32)));
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Penalty Rounding & Fund Conservation Table Tests
    // ═══════════════════════════════════════════════════════════════════════════

    #[test]
    fn test_withdraw_early_penalty_conservation_table() {
        struct Case {
            name: &'static str,
            principal: i128,
            fee_bps: u32,
            penalty_bps: u32,
            duration: u64,
            exit_offset: u64,
        }

        let cases = [
            // Tiny amounts where integer division truncates penalty to 0
            Case {
                name: "tiny_1_unit_1_bps",
                principal: 1,
                fee_bps: 0,
                penalty_bps: 1,
                duration: 100,
                exit_offset: 0,
            },
            Case {
                name: "tiny_1_unit_5000_bps",
                principal: 1,
                fee_bps: 0,
                penalty_bps: 5_000,
                duration: 100,
                exit_offset: 50,
            },
            Case {
                name: "tiny_1_unit_10000_bps",
                principal: 1,
                fee_bps: 0,
                penalty_bps: 10_000,
                duration: 100,
                exit_offset: 99,
            },
            Case {
                name: "tiny_7_units_333_bps_with_fee",
                principal: 7,
                fee_bps: 250,
                penalty_bps: 333,
                duration: 86_400,
                exit_offset: 86_399,
            },
            Case {
                name: "tiny_99_units_100_bps",
                principal: 99,
                fee_bps: 100,
                penalty_bps: 100,
                duration: 1_000,
                exit_offset: 999,
            },
            // Exact 10_000 bps (100% penalty)
            Case {
                name: "full_penalty_10000_bps_no_fee",
                principal: 100_000,
                fee_bps: 0,
                penalty_bps: 10_000,
                duration: 86_400,
                exit_offset: 0,
            },
            Case {
                name: "full_penalty_10000_bps_with_fee",
                principal: 100_000,
                fee_bps: 250,
                penalty_bps: 10_000,
                duration: 86_400,
                exit_offset: 43_200,
            },
            // Last-second exits (1 second before maturity)
            Case {
                name: "last_second_exit_min_duration",
                principal: 10_000,
                fee_bps: 0,
                penalty_bps: 1_000,
                duration: MIN_BOND_DURATION,
                exit_offset: 0,
            },
            Case {
                name: "last_second_exit_max_duration",
                principal: 123_456_789,
                fee_bps: 150,
                penalty_bps: 333,
                duration: MAX_BOND_DURATION,
                exit_offset: MAX_BOND_DURATION - 1,
            },
            Case {
                name: "last_second_exit_9999_bps",
                principal: 10_001,
                fee_bps: 1,
                penalty_bps: 9_999,
                duration: 3_600,
                exit_offset: 3_599,
            },
            // Mid-lock non-divisible amounts with creation fee + penalty
            Case {
                name: "odd_principal_with_fee_and_penalty",
                principal: 999_999,
                fee_bps: 333,
                penalty_bps: 777,
                duration: 86_400,
                exit_offset: 12_345,
            },
        ];

        for case in cases {
            let (e, admin, token_addr, client) = setup();
            let token_client = token::Client::new(&e, &token_addr);

            let fee_treasury = Address::generate(&e);
            let penalty_treasury = Address::generate(&e);
            let fee_collector = Address::generate(&e);
            let owner = Address::generate(&e);

            client.set_fee_config(&admin, &fee_treasury, &case.fee_bps);
            client.set_penalty_config(&admin, &penalty_treasury, &case.penalty_bps);

            let owner_initial = token_client.balance(&owner);
            let penalty_treasury_initial = token_client.balance(&penalty_treasury);
            let fee_collector_initial = token_client.balance(&fee_collector);
            let contract_initial = token_client.balance(&client.address);

            let start_ts: u64 = 1_000_000;
            set_timestamp(&e, start_ts);

            let bond = client.create_bond(&owner, &case.principal, &case.duration);

            set_timestamp(&e, start_ts + case.exit_offset);
            client.withdraw_early(&owner);

            let expected_fee = (case.principal * case.fee_bps as i128) / BPS_DENOMINATOR;
            let expected_net_bond = case.principal - expected_fee;
            let expected_penalty = (expected_net_bond * case.penalty_bps as i128) / BPS_DENOMINATOR;
            let expected_payout = expected_net_bond - expected_penalty;

            let fee_collected = if expected_fee > 0 {
                client.collect_fees(&admin, &fee_collector)
            } else {
                0
            };

            let owner_after = token_client.balance(&owner);
            let penalty_treasury_after = token_client.balance(&penalty_treasury);
            let fee_collector_after = token_client.balance(&fee_collector);
            let contract_after = token_client.balance(&client.address);

            let payout = owner_after - (owner_initial - case.principal);
            let penalty_received = penalty_treasury_after - penalty_treasury_initial;
            let fee_received = fee_collector_after - fee_collector_initial;
            let contract_delta = contract_after - contract_initial;

            assert_eq!(bond.amount, expected_net_bond, "case {}", case.name);
            assert_eq!(fee_collected, expected_fee, "case {}", case.name);
            assert_eq!(fee_received, expected_fee, "case {}", case.name);
            assert_eq!(penalty_received, expected_penalty, "case {}", case.name);
            assert_eq!(payout, expected_payout, "case {}", case.name);

            // Conservation of funds: non-negative, bounded by principal, exact sum, zero dust.
            assert!(payout >= 0, "case {}: negative payout", case.name);
            assert!(
                penalty_received >= 0,
                "case {}: negative penalty",
                case.name
            );
            assert!(fee_received >= 0, "case {}: negative fee", case.name);
            assert!(
                payout <= case.principal,
                "case {}: payout exceeds principal",
                case.name
            );
            assert!(
                penalty_received <= case.principal,
                "case {}: penalty exceeds principal",
                case.name
            );
            assert!(
                fee_received <= case.principal,
                "case {}: fee exceeds principal",
                case.name
            );
            assert_eq!(
                penalty_received + payout + fee_received,
                case.principal,
                "case {}: funds not conserved",
                case.name
            );
            assert_eq!(
                contract_delta, 0,
                "case {}: unexpected balance left in contract",
                case.name
            );
        }
    }

    #[test]
    fn test_withdraw_early_penalty_zero_bps_disables_early_exit_and_conserves_principal() {
        let (e, admin, token_addr, client) = setup();
        let token_client = token::Client::new(&e, &token_addr);

        let penalty_treasury = Address::generate(&e);
        let owner = Address::generate(&e);
        let principal: i128 = 10_000;
        let duration: u64 = 1_000;

        client.set_penalty_config(&admin, &penalty_treasury, &0_u32);

        let owner_initial = token_client.balance(&owner);
        let start_ts: u64 = 5_000;
        set_timestamp(&e, start_ts);
        client.create_bond(&owner, &principal, &duration);

        // Last-second early exit with 0 bps penalty must be rejected.
        set_timestamp(&e, start_ts + duration - 1);
        let early_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.withdraw_early(&owner);
        }));
        assert!(early_res.is_err());

        // Bond remains active and full principal is returned at maturity.
        set_timestamp(&e, start_ts + duration);
        client.withdraw(&owner);
        assert_eq!(token_client.balance(&owner), owner_initial);
    }
}

#[cfg(test)]
mod test_reentrancy;
