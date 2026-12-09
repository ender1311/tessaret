//! Tessaret (TESS) coin rules: blocks, signed payments, proof-of-work and validation.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// Base units per TESS; all amounts are whole base units (like Bitcoin satoshis or Solana lamports).
pub const UNITS_PER_TESS: u64 = 100_000_000;
/// Block subsidy before the first halving.
pub const INITIAL_SUBSIDY: u64 = 50 * UNITS_PER_TESS;
/// Blocks between halvings (Bitcoin: 210,000; short here so halvings are visible).
pub const HALVING_INTERVAL: u64 = 100;
/// Most payments one block may carry.
pub const MAX_TXS_PER_BLOCK: usize = 100;
/// Leading zero bits required before the first retarget.
pub const INITIAL_BITS: u32 = 20;
/// Block time the difficulty adjustment aims for.
pub const TARGET_BLOCK_SECS: u64 = 5;
/// Blocks between difficulty adjustments.
pub const RETARGET_INTERVAL: u64 = 10;
pub const MIN_BITS: u32 = 16;
pub const MAX_BITS: u32 = 40;
/// How far ahead of the validating node's clock a block may be (Bitcoin: 2 hours).
const MAX_FUTURE_SECS: u64 = 7_200;
/// Blocks in the median-time-past window (Bitcoin: 11).
const MEDIAN_SPAN: usize = 11;

/// New coins minted by block `index`: halves every HALVING_INTERVAL blocks, so supply is capped.
pub fn block_subsidy(index: u64) -> u64 {
    let halvings = index / HALVING_INTERVAL;
    if index == 0 || halvings >= 64 {
        return 0;
    }
    INITIAL_SUBSIDY >> halvings
}

/// Every TESS unit that will ever exist: the sum of all block subsidies.
pub fn max_supply() -> u64 {
    (1..64 * HALVING_INTERVAL).map(block_subsidy).sum()
}

/// Decodes a base58 address (Solana style) into a 32-byte Ed25519 public key.
pub(crate) fn decode_address(addr: &str) -> Result<[u8; 32], String> {
    bs58::decode(addr)
        .into_vec()
        .ok()
        .and_then(|b| b.try_into().ok())
        // Echo only a prefix: an attacker-sized input must not bloat logs or error replies.
        .ok_or_else(|| {
            let shown: String = addr.chars().take(16).collect();
            format!("bad address {shown:?} (not 32 bytes of base58)")
        })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Tx {
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
    pub signature: String,
}

impl Tx {
    pub fn new_signed(key: &SigningKey, to: &str, amount: u64, fee: u64, nonce: u64) -> Tx {
        let mut tx = Tx {
            from: bs58::encode(key.verifying_key().as_bytes()).into_string(),
            to: to.to_string(),
            amount,
            fee,
            nonce,
            signature: String::new(),
        };
        tx.signature = hex::encode(key.sign(&tx.signing_bytes()).to_bytes());
        tx
    }

    /// JSON of every field except `signature`, in declared order.
    fn signing_bytes(&self) -> Vec<u8> {
        let fields = (&self.from, &self.to, self.amount, self.fee, self.nonce);
        serde_json::to_vec(&fields).unwrap()
    }

    pub fn verify_signature(&self) -> Result<(), String> {
        // Stops spending from a malformed sender that no key could own.
        let from = decode_address(&self.from).map_err(|e| format!("bad signature ({e})"))?;
        // Stops garbage or wrong-length signatures before any crypto runs.
        let sig: [u8; 64] = hex::decode(&self.signature)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("bad signature (not 64 hex bytes)")?;
        // Stops malleability: only canonical lowercase hex, so one signature cannot appear as several different Txs.
        if self.signature != hex::encode(sig) {
            return Err("bad signature (not lowercase hex)".into());
        }
        let key =
            VerifyingKey::from_bytes(&from).map_err(|_| "bad signature (invalid sender key)")?;
        // Stops theft: only the holder of `from`'s private key can authorize spending; strict rejects non-canonical signature bytes.
        key.verify_strict(&self.signing_bytes(), &Signature::from_bytes(&sig))
            .map_err(|_| "bad signature".to_string())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Block {
    pub index: u64,
    pub prev_hash: String,
    pub timestamp: u64,
    pub bits: u32,
    pub miner: String,
    pub reward: u64,
    pub txs: Vec<Tx>,
    pub nonce: u64,
    pub hash: String,
}

impl Block {
    /// Hex SHA-256 of the JSON of every field except `hash`, in declared order.
    pub fn compute_hash(&self) -> String {
        let fields = (
            self.index,
            &self.prev_hash,
            self.timestamp,
            self.bits,
            &self.miner,
            self.reward,
            &self.txs,
            self.nonce,
        );
        hex::encode(Sha256::digest(serde_json::to_vec(&fields).unwrap()))
    }
}

/// The fixed first block every node starts from; it carries no work and pays nothing.
pub fn genesis() -> Block {
    let mut b = Block {
        index: 0,
        prev_hash: "0".repeat(64),
        timestamp: 1765152000,
        bits: 0,
        miner: String::new(),
        reward: 0,
        txs: vec![],
        nonce: 0,
        hash: String::new(),
    };
    b.hash = b.compute_hash();
    b
}

/// True if the hash starts with at least `bits` zero bits.
pub fn meets_difficulty(hash_hex: &str, bits: u32) -> bool {
    let Ok(bytes) = hex::decode(hash_hex) else {
        return false;
    };
    let mut zeros = 0;
    for byte in bytes {
        zeros += byte.leading_zeros();
        if byte != 0 {
            break;
        }
    }
    zeros >= bits
}

/// Bits required for the block after `chain`'s tip (Bitcoin-style retargeting).
pub fn next_bits(chain: &[Block]) -> u32 {
    let n = chain.len();
    let interval = RETARGET_INTERVAL as usize;
    // The window must not reach genesis, whose timestamp is a fixed date, not mining time; so the first retarget is block 20.
    let (Some(tip), true) = (chain.last(), n > interval) else {
        return INITIAL_BITS;
    };
    if !n.is_multiple_of(interval) {
        return tip.bits;
    }
    let took = tip
        .timestamp
        .saturating_sub(chain[n - 1 - interval].timestamp);
    let target = RETARGET_INTERVAL * TARGET_BLOCK_SECS;
    let bits = if took < target / 2 {
        tip.bits.saturating_add(1)
    } else if took > target * 2 {
        tip.bits.saturating_sub(1)
    } else {
        tip.bits
    };
    bits.clamp(MIN_BITS, MAX_BITS)
}

/// Median timestamp of the last MEDIAN_SPAN blocks (Bitcoin's median time past).
fn median_time_past(chain: &[Block]) -> u64 {
    let mut times: Vec<u64> = chain
        .iter()
        .rev()
        .take(MEDIAN_SPAN)
        .map(|b| b.timestamp)
        .collect();
    times.sort_unstable();
    times.get(times.len() / 2).copied().unwrap_or(0)
}

/// Mines the block after `chain`'s tip (single-threaded nonce search from 0).
/// `chain` must hold at least genesis; `txs` are already chosen (see `select_txs`).
pub fn mine(chain: &[Block], miner: &str, reward: u64, txs: Vec<Tx>, now: u64) -> Block {
    let prev = chain.last().expect("chain holds at least genesis");
    let mut b = Block {
        index: prev.index + 1,
        prev_hash: prev.hash.clone(),
        // Bitcoin's rule: never earlier than median time past + 1, or the block would be invalid.
        timestamp: now.max(median_time_past(chain) + 1),
        bits: next_bits(chain),
        miner: miner.to_string(),
        reward,
        txs,
        nonce: 0,
        hash: String::new(),
    };
    loop {
        b.hash = b.compute_hash();
        if meets_difficulty(&b.hash, b.bits) {
            return b;
        }
        b.nonce += 1;
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ledger {
    pub balances: HashMap<String, u64>,
    pub nonces: HashMap<String, u64>,
}

impl Ledger {
    pub fn balance(&self, addr: &str) -> u64 {
        self.balances.get(addr).copied().unwrap_or(0)
    }

    pub fn next_nonce(&self, addr: &str) -> u64 {
        self.nonces.get(addr).copied().unwrap_or(0)
    }

    /// Applies one payment (the fee leaves the sender; the block's reward pays it to the miner),
    /// or changes nothing and returns why it is invalid.
    pub fn apply_tx(&mut self, tx: &Tx) -> Result<(), String> {
        tx.verify_signature()?;
        // Stops pointless zero-value spam that would still burn the sender's nonces.
        if tx.amount == 0 {
            return Err("zero amount".into());
        }
        // Stops coins being sent to a malformed address where nobody could ever spend them.
        decode_address(&tx.to)?;
        let expected = self.next_nonce(&tx.from);
        // Stops replay: an old signed payment cannot be submitted again, in a later block or the same one.
        if tx.nonce != expected {
            return Err(format!("bad nonce (expected {expected}, got {})", tx.nonce));
        }
        // Stops minting by wraparound: amount + fee must not overflow u64.
        let cost = tx
            .amount
            .checked_add(tx.fee)
            .ok_or("amount + fee overflows")?;
        let has = self.balance(&tx.from);
        // Stops overspending: checked_sub refuses to let a balance go negative or wrap.
        let from_after = has
            .checked_sub(cost)
            .ok_or(format!("insufficient balance (has {has}, needs {cost})"))?;
        let to_before = if tx.from == tx.to {
            from_after
        } else {
            self.balance(&tx.to)
        };
        // Stops minting by wraparound: a credit that would overflow u64 is refused.
        let to_after = to_before
            .checked_add(tx.amount)
            .ok_or("payee balance would overflow")?;
        // Stops a nonce wrapping to 0, which would make every old payment replayable.
        let next = expected.checked_add(1).ok_or("nonce exhausted")?;
        self.balances.insert(tx.from.clone(), from_after);
        self.balances.insert(tx.to.clone(), to_after);
        self.nonces.insert(tx.from.clone(), next);
        Ok(())
    }
}

/// Picks payments for the next block: highest fee first (as Bitcoin miners do), skipping any
/// that would fail, up to MAX_TXS_PER_BLOCK.
/// shortcut: one pass, so a sender's higher-fee later-nonce tx waits a block if it sorts first; chain txs by sender if that matters.
pub fn select_txs(ledger: &Ledger, mempool: &[Tx]) -> Vec<Tx> {
    let mut sorted: Vec<&Tx> = mempool.iter().collect();
    sorted.sort_by_key(|tx| std::cmp::Reverse(tx.fee));
    let mut scratch = ledger.clone();
    let mut picked = Vec::new();
    for tx in sorted {
        if picked.len() == MAX_TXS_PER_BLOCK {
            break;
        }
        if scratch.apply_tx(tx).is_ok() {
            picked.push(tx.clone());
        }
    }
    picked
}

/// Checks `block` as the successor of `chain_so_far`'s tip and returns the ledger after it.
/// `now` is the validating node's clock (unix seconds).
pub fn validate_next(
    ledger: &Ledger,
    chain_so_far: &[Block],
    block: &Block,
    now: u64,
) -> Result<Ledger, String> {
    let tip = chain_so_far.last().ok_or("no previous block")?;
    // Stops reordering or duplicating blocks: heights must count up by one.
    if Some(block.index) != tip.index.checked_add(1) {
        return Err(format!(
            "index {} does not follow {}",
            block.index, tip.index
        ));
    }
    // Stops splicing: a block must commit to the exact block before it.
    if block.prev_hash != tip.hash {
        return Err("prev_hash does not match the previous block".into());
    }
    // Stops oversized blocks that would slow every node (Bitcoin caps block size); checked before hashing.
    if block.txs.len() > MAX_TXS_PER_BLOCK {
        return Err(format!(
            "too many txs ({} > {MAX_TXS_PER_BLOCK})",
            block.txs.len()
        ));
    }
    // Stops tampering: any edit to a mined block changes its hash.
    if block.hash != block.compute_hash() {
        return Err("hash mismatch (block contents were changed)".into());
    }
    // Stops a miner declaring an easier target than the retarget rule allows.
    let want = next_bits(chain_so_far);
    if block.bits != want {
        return Err(format!(
            "wrong difficulty ({} bits, need {want})",
            block.bits
        ));
    }
    // Stops cheap rewrites: every block must carry real proof-of-work.
    if !meets_difficulty(&block.hash, block.bits) {
        return Err("insufficient work (hash does not meet difficulty)".into());
    }
    // Stops backdating to fake slow blocks and lower difficulty (Bitcoin's median-time-past rule).
    let median = median_time_past(chain_so_far);
    if block.timestamp <= median {
        return Err(format!(
            "timestamp {} not after median {median}",
            block.timestamp
        ));
    }
    // Stops future-dating to fake slow blocks (Bitcoin's 2-hour limit).
    if block.timestamp > now.saturating_add(MAX_FUTURE_SECS) {
        return Err(format!(
            "timestamp {} too far in the future",
            block.timestamp
        ));
    }
    // Stops minting by wraparound: a fee total that overflows u64 is refused.
    let fees = block
        .txs
        .iter()
        .try_fold(0u64, |sum, tx| sum.checked_add(tx.fee))
        .ok_or("fees overflow")?;
    // Stops minting by wraparound: subsidy + fees must fit in u64.
    let due = block_subsidy(block.index)
        .checked_add(fees)
        .ok_or("reward overflows")?;
    // Stops a miner minting more than subsidy + fees (the --cheat node), which would break the supply cap.
    if block.reward != due {
        return Err(format!("wrong reward {} (must be {due})", block.reward));
    }
    // Stops the reward going to a malformed address (and junk in the ledger); Solana-style base58 keys only.
    decode_address(&block.miner).map_err(|e| format!("miner {e}"))?;
    // shortcut: clones the whole ledger per block, so validating a chain is quadratic; keep a mutable ledger with rollback if chains get long.
    let mut next = ledger.clone();
    for (i, tx) in block.txs.iter().enumerate() {
        next.apply_tx(tx).map_err(|e| format!("{e} on tx {i}"))?;
    }
    // Reward is credited after the txs, so a miner cannot spend it inside the block that earns it.
    let miner_after = next
        .balance(&block.miner)
        .checked_add(block.reward)
        .ok_or("miner balance would overflow")?;
    next.balances.insert(block.miner.clone(), miner_after);
    Ok(next)
}

/// Validates a whole chain from genesis and returns the final ledger.
pub fn validate_chain(chain: &[Block], now: u64) -> Result<Ledger, String> {
    // Stops a forged history: every node must start from the same hard-coded genesis.
    if chain.first() != Some(&genesis()) {
        return Err("block 0: genesis mismatch".into());
    }
    let mut ledger = Ledger::default();
    for i in 1..chain.len() {
        ledger = validate_next(&ledger, &chain[..i], &chain[i], now)
            .map_err(|e| format!("block {i}: {e}"))?;
    }
    Ok(ledger)
}

/// Total proof-of-work (Bitcoin's chainwork): each non-genesis block adds `1 << bits`.
pub fn total_work(chain: &[Block]) -> u128 {
    chain
        .iter()
        .skip(1)
        // checked_shl: a peer's unvalidated chain with absurd `bits` must not panic the node.
        .map(|b| 1u128.checked_shl(b.bits).unwrap_or(0))
        .fold(0, u128::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    const U: u64 = UNITS_PER_TESS;
    /// Clock used for mining in tests.
    const NOW: u64 = 1_800_000_000;
    /// Clock the validating node uses in tests (a little after NOW).
    const CHECK_NOW: u64 = NOW + 3_600;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn addr(k: &SigningKey) -> String {
        bs58::encode(k.verifying_key().as_bytes()).into_string()
    }

    /// Reward an honest miner may claim for the block after `chain`.
    fn reward_for(chain: &[Block], txs: &[Tx]) -> u64 {
        block_subsidy(chain.len() as u64) + txs.iter().map(|t| t.fee).sum::<u64>()
    }

    /// Genesis plus block 1 mined by `key(1)`, so `key(1)` holds 50 TESS.
    fn start() -> (SigningKey, String, Vec<Block>) {
        let miner = key(1);
        let mut chain = vec![genesis()];
        push(&mut chain, &addr(&miner), vec![]);
        (miner, addr(&key(2)), chain)
    }

    fn push(chain: &mut Vec<Block>, miner: &str, txs: Vec<Tx>) {
        let reward = reward_for(chain, &txs);
        push_with_reward(chain, miner, reward, txs);
    }

    fn push_with_reward(chain: &mut Vec<Block>, miner: &str, reward: u64, txs: Vec<Tx>) {
        let b = mine(chain, miner, reward, txs, NOW);
        chain.push(b);
    }

    /// Re-searches the nonce after a test edits a block, so only the edited rule fails.
    fn regrind(b: &mut Block) {
        b.nonce = 0;
        loop {
            b.hash = b.compute_hash();
            if meets_difficulty(&b.hash, b.bits) {
                return;
            }
            b.nonce += 1;
        }
    }

    fn err(chain: &[Block]) -> String {
        validate_chain(chain, CHECK_NOW).unwrap_err()
    }

    #[test]
    fn valid_chain_passes() {
        let (miner, payee, mut chain) = start();
        let m = addr(&miner);
        push(
            &mut chain,
            &m,
            vec![Tx::new_signed(&miner, &payee, 10 * U, 0, 0)],
        );
        let ledger = validate_chain(&chain, CHECK_NOW).unwrap();
        assert_eq!(ledger.balance(&m), 90 * U);
        assert_eq!(ledger.balance(&payee), 10 * U);
        assert_eq!(ledger.next_nonce(&m), 1);
    }

    #[test]
    fn tampered_amount_fails() {
        let (miner, payee, mut chain) = start();
        push(
            &mut chain,
            &addr(&miner),
            vec![Tx::new_signed(&miner, &payee, 10 * U, 0, 0)],
        );
        chain[2].txs[0].amount = 20 * U;
        assert!(err(&chain).contains("block 2"), "{}", err(&chain));
    }

    #[test]
    fn forged_signature_fails() {
        let (miner, payee, mut chain) = start();
        let mut tx = Tx::new_signed(&key(3), &payee, 10 * U, 0, 0);
        tx.from = addr(&miner);
        push(&mut chain, &addr(&miner), vec![tx]);
        assert!(err(&chain).contains("signature"), "{}", err(&chain));
    }

    #[test]
    fn overspend_fails() {
        let (miner, payee, mut chain) = start();
        push(
            &mut chain,
            &addr(&miner),
            vec![Tx::new_signed(&miner, &payee, 60 * U, 0, 0)],
        );
        assert!(err(&chain).contains("balance"), "{}", err(&chain));
    }

    #[test]
    fn replayed_nonce_fails() {
        let (miner, payee, mut chain) = start();
        let m = addr(&miner);
        let tx = Tx::new_signed(&miner, &payee, 10 * U, 0, 0);
        push(&mut chain, &m, vec![tx.clone()]);
        push(&mut chain, &m, vec![tx]);
        let e = err(&chain);
        assert!(e.contains("block 3") && e.contains("nonce"), "{e}");
    }

    #[test]
    fn same_nonce_twice_in_block_fails() {
        let (miner, payee, mut chain) = start();
        let txs = vec![
            Tx::new_signed(&miner, &payee, 10 * U, 0, 0),
            Tx::new_signed(&miner, &payee, 20 * U, 0, 0),
        ];
        push(&mut chain, &addr(&miner), txs);
        assert!(err(&chain).contains("nonce"), "{}", err(&chain));
    }

    #[test]
    fn zero_and_overflow_amounts_fail() {
        let payer = key(1);
        let payee = addr(&key(2));
        let mut ledger = Ledger::default();
        ledger.balances.insert(addr(&payer), 50 * U);
        for (amount, fee) in [(0, 0), (u64::MAX, 0), (u64::MAX, 1), (1, u64::MAX)] {
            let tx = Tx::new_signed(&payer, &payee, amount, fee, 0);
            assert!(
                ledger.apply_tx(&tx).is_err(),
                "amount {amount} fee {fee} accepted"
            );
        }
        // Crediting a payee already near u64::MAX must error, not wrap or panic.
        ledger.balances.insert(payee.clone(), u64::MAX - 5);
        assert!(
            ledger
                .apply_tx(&Tx::new_signed(&payer, &payee, 10, 0, 0))
                .is_err()
        );
        assert_eq!(
            ledger.balance(&addr(&payer)),
            50 * U,
            "failed tx must not move money"
        );
        assert_eq!(
            ledger.next_nonce(&addr(&payer)),
            0,
            "failed tx must not use a nonce"
        );
    }

    #[test]
    fn wrong_reward_fails() {
        let (miner, _, mut chain) = start();
        push_with_reward(&mut chain, &addr(&miner), 1_000_000 * U, vec![]);
        assert!(err(&chain).contains("reward"), "{}", err(&chain));
    }

    #[test]
    fn reward_must_match_subsidy_plus_fees() {
        let (miner, payee, chain) = start();
        let m = addr(&miner);
        let txs = vec![Tx::new_signed(&miner, &payee, U, 3, 0)];
        let exact = reward_for(&chain, &txs);
        for bad in [exact + 1, exact - 1] {
            let mut c = chain.clone();
            push_with_reward(&mut c, &m, bad, txs.clone());
            assert!(err(&c).contains("reward"), "{}", err(&c));
        }
        let mut c = chain.clone();
        push_with_reward(&mut c, &m, exact, txs);
        assert!(validate_chain(&c, CHECK_NOW).is_ok());
    }

    #[test]
    fn fees_paid_to_miner() {
        let (payer, payee, mut chain) = start();
        let other_miner = addr(&key(3));
        push(
            &mut chain,
            &other_miner,
            vec![Tx::new_signed(&payer, &payee, 10 * U, U, 0)],
        );
        let ledger = validate_chain(&chain, CHECK_NOW).unwrap();
        assert_eq!(ledger.balance(&addr(&payer)), 39 * U);
        assert_eq!(ledger.balance(&payee), 10 * U);
        assert_eq!(ledger.balance(&other_miner), block_subsidy(2) + U);
    }

    #[test]
    fn too_many_txs_rejected() {
        let (miner, payee, mut chain) = start();
        // Not mined: the size limit is checked before the (expensive) hash of a huge block.
        let mut b = chain[1].clone();
        b.index = 2;
        b.prev_hash = chain[1].hash.clone();
        b.txs = (0..=MAX_TXS_PER_BLOCK as u64)
            .map(|n| Tx::new_signed(&miner, &payee, 1, 0, n))
            .collect();
        chain.push(b);
        assert!(err(&chain).contains("too many"), "{}", err(&chain));
    }

    #[test]
    fn select_txs_orders_by_fee_and_skips_invalid() {
        let (a, b, c) = (key(1), key(2), key(3));
        let payee = addr(&key(9));
        let mut ledger = Ledger::default();
        ledger.balances.insert(addr(&a), 10);
        ledger.balances.insert(addr(&b), 10);
        let low = Tx::new_signed(&a, &payee, 1, 1, 0);
        let high = Tx::new_signed(&b, &payee, 1, 5, 0);
        let broke = Tx::new_signed(&c, &payee, 1, 100, 0); // c has no balance
        let picked = select_txs(&ledger, &[low.clone(), broke, high.clone()]);
        assert_eq!(picked, vec![high, low]);

        let keys: Vec<SigningKey> = (10..=10 + MAX_TXS_PER_BLOCK as u8 + 20).map(key).collect();
        for k in &keys {
            ledger.balances.insert(addr(k), 10);
        }
        let mempool: Vec<Tx> = keys
            .iter()
            .map(|k| Tx::new_signed(k, &payee, 1, 1, 0))
            .collect();
        assert_eq!(select_txs(&ledger, &mempool).len(), MAX_TXS_PER_BLOCK);
    }

    /// Unmined blocks with chosen timestamps: `next_bits` only reads timestamps and bits.
    fn timed_chain(len: usize, gap: u64, bits: u32) -> Vec<Block> {
        let mut chain = vec![genesis()];
        for i in 1..len as u64 {
            let mut b = genesis();
            b.index = i;
            b.timestamp = NOW + i * gap;
            b.bits = bits;
            chain.push(b);
        }
        chain
    }

    #[test]
    fn difficulty_rises_when_blocks_fast() {
        // 20 blocks so the next is block 20: the last 10 took 10 s, under half of 50 s.
        assert_eq!(
            next_bits(&timed_chain(20, 1, INITIAL_BITS)),
            INITIAL_BITS + 1
        );
        assert_eq!(
            next_bits(&timed_chain(20, 1, MAX_BITS)),
            MAX_BITS,
            "clamped"
        );
        assert_eq!(
            next_bits(&timed_chain(20, TARGET_BLOCK_SECS, 22)),
            22,
            "on target"
        );
        assert_eq!(next_bits(&timed_chain(21, 1, 22)), 22, "between retargets");
        assert_eq!(
            next_bits(&timed_chain(5, 1, 30)),
            INITIAL_BITS,
            "before first retarget"
        );
    }

    #[test]
    fn difficulty_falls_when_blocks_slow() {
        // The last 10 took 200 s, over double 50 s.
        assert_eq!(
            next_bits(&timed_chain(20, 20, INITIAL_BITS)),
            INITIAL_BITS - 1
        );
        assert_eq!(
            next_bits(&timed_chain(20, 20, MIN_BITS)),
            MIN_BITS,
            "clamped"
        );
    }

    #[test]
    fn wrong_bits_rejected() {
        let (miner, _, mut chain) = start();
        let mut b = mine(&chain, &addr(&miner), block_subsidy(2), vec![], NOW);
        b.bits = MIN_BITS; // claim an easier target than the chain requires
        regrind(&mut b);
        chain.push(b);
        assert!(err(&chain).contains("difficulty"), "{}", err(&chain));
    }

    #[test]
    fn weak_hash_fails() {
        let (miner, _, mut chain) = start();
        let mut b = mine(&chain, &addr(&miner), block_subsidy(2), vec![], NOW);
        loop {
            b.nonce += 1;
            b.hash = b.compute_hash();
            if !meets_difficulty(&b.hash, b.bits) {
                break;
            }
        }
        chain.push(b);
        assert!(err(&chain).contains("work"), "{}", err(&chain));
    }

    #[test]
    fn timestamp_before_median_rejected() {
        let (miner, _, mut chain) = start();
        push(&mut chain, &addr(&miner), vec![]);
        let mut b = mine(&chain, &addr(&miner), block_subsidy(3), vec![], NOW);
        b.timestamp = chain[0].timestamp; // older than the median of the last blocks
        regrind(&mut b);
        chain.push(b);
        assert!(err(&chain).contains("timestamp"), "{}", err(&chain));
    }

    #[test]
    fn timestamp_far_future_rejected() {
        let (miner, _, mut chain) = start();
        let mut b = mine(&chain, &addr(&miner), block_subsidy(2), vec![], NOW);
        b.timestamp = CHECK_NOW + 7_201;
        regrind(&mut b);
        chain.push(b);
        assert!(err(&chain).contains("timestamp"), "{}", err(&chain));
    }

    #[test]
    fn bad_base58_address_rejected() {
        let payer = key(1);
        let mut ledger = Ledger::default();
        ledger.balances.insert(addr(&payer), 50);
        // '0', 'O', 'I' and 'l' are not in the base58 alphabet; "abc" decodes but is too short.
        for bad_to in ["0OIl", "abc", ""] {
            let tx = Tx::new_signed(&payer, bad_to, 1, 0, 0);
            assert!(ledger.apply_tx(&tx).is_err(), "to {bad_to:?} accepted");
        }
        let mut tx = Tx::new_signed(&payer, &addr(&key(2)), 1, 0, 0);
        tx.from = "0OIl".into();
        assert!(tx.verify_signature().is_err());
        tx.from = hex::encode(payer.verifying_key().as_bytes()); // hex is not an address
        assert!(tx.verify_signature().is_err());
        assert_eq!(ledger.balance(&addr(&payer)), 50);
    }

    #[test]
    fn uppercase_signature_rejected() {
        let payer = key(1);
        let mut tx = Tx::new_signed(&payer, &addr(&key(2)), 1, 0, 0);
        assert!(tx.verify_signature().is_ok());
        // Same signature bytes, different Tx: a third party could relay a copy with a new identity.
        tx.signature = tx.signature.to_uppercase();
        assert!(tx.verify_signature().is_err());
    }

    #[test]
    fn bad_miner_address_rejected() {
        let (_, _, mut chain) = start();
        push(&mut chain, "not-an-address", vec![]);
        assert!(err(&chain).contains("miner"), "{}", err(&chain));
    }

    #[test]
    fn address_error_is_truncated() {
        let long = "0".repeat(10_000);
        assert!(decode_address(&long).unwrap_err().len() < 100);
    }

    #[test]
    fn broken_link_fails() {
        let (miner, _, mut chain) = start();
        let mut forked = chain.clone();
        forked[1].hash = "ab".repeat(32);
        let b = mine(&forked, &addr(&miner), block_subsidy(2), vec![], NOW);
        chain.push(b);
        assert!(err(&chain).contains("prev"), "{}", err(&chain));
    }

    #[test]
    fn halving_schedule() {
        assert_eq!(block_subsidy(0), 0, "genesis pays nothing");
        assert_eq!(block_subsidy(1), 50 * U);
        assert_eq!(block_subsidy(99), 50 * U);
        assert_eq!(block_subsidy(100), 25 * U);
        assert_eq!(block_subsidy(6_399), INITIAL_SUBSIDY >> 63);
        assert_eq!(block_subsidy(6_400), 0, "shift of 64 must not panic");
        assert_eq!(block_subsidy(u64::MAX), 0);
    }

    #[test]
    fn max_supply_is_capped() {
        assert!(max_supply() < 10_000 * U);
        assert!(max_supply() > 9_900 * U);
    }

    #[test]
    fn total_work_counts_blocks() {
        let (miner, _, mut chain) = start();
        push(&mut chain, &addr(&miner), vec![]);
        let two = total_work(&chain);
        push(&mut chain, &addr(&miner), vec![]);
        assert!(total_work(&chain) > two);
        assert_eq!(two, 2 << INITIAL_BITS);
        // A bogus `bits` from an unvalidated peer chain must not panic.
        let mut bogus = chain.clone();
        bogus[1].bits = 200;
        total_work(&bogus);
    }
}
