//! A Tessaret node: an Axum server that gossips payments and blocks to its peers and follows
//! the most-work valid chain. Not hardened for the internet: bind it to 127.0.0.1 only.

use crate::chain::{
    Block, Ledger, MIN_BITS, Tx, UNITS_PER_TESS, block_subsidy, genesis, meets_difficulty, mine,
    select_txs, total_work, validate_chain, validate_next,
};
use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use std::collections::HashSet;
use std::fmt::Display;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

pub struct NodeConfig {
    pub name: String,
    pub listen: SocketAddr,
    /// Base URLs such as `http://127.0.0.1:7002`.
    pub peers: Vec<String>,
    pub cheat: bool,
    /// Data dir; the chain lives in `<home>/nodes/<name>/chain.json`.
    pub home: PathBuf,
}

/// Everything that changes, behind one lock (never held across a network `.await`).
struct Store {
    path: PathBuf,
    chain: Vec<Block>,
    ledger: Ledger,
    mempool: Vec<Tx>,
    /// Signatures and block hashes already accepted, so gossip does not loop.
    /// shortcut: grows forever; prune by age if nodes run for weeks.
    seen: HashSet<String>,
}

impl Store {
    /// Ledger with every pending tx applied, for nonces and the mempool check.
    fn pending(&self) -> Ledger {
        let mut l = self.ledger.clone();
        for tx in &self.mempool {
            let _ = l.apply_tx(tx);
        }
        l
    }

    /// Keeps only the candidates that still apply on top of the current ledger, in order.
    fn refill_mempool(&mut self, candidates: Vec<Tx>) {
        let mut l = self.ledger.clone();
        self.mempool = candidates
            .into_iter()
            .filter(|tx| l.apply_tx(tx).is_ok())
            .collect();
    }

    fn extend(&mut self, block: Block, ledger: Ledger) -> Result<(), String> {
        self.seen.insert(block.hash.clone());
        self.chain.push(block);
        self.ledger = ledger;
        let old = std::mem::take(&mut self.mempool);
        self.refill_mempool(old);
        self.save()
    }

    /// Writes a temp file, flushes it to disk, then renames it, so neither a crash nor a power
    /// loss can leave a half-written or empty chain.
    fn save(&self) -> Result<(), String> {
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec(&self.chain).map_err(|e| e.to_string())?;
        std::fs::File::create(&tmp)
            .and_then(|mut f| {
                std::io::Write::write_all(&mut f, &bytes)?;
                f.sync_all()
            })
            .and_then(|_| std::fs::rename(&tmp, &self.path))
            .map_err(|e| format!("saving {}: {e}", self.path.display()))
    }
}

struct Node {
    name: String,
    peers: Vec<String>,
    cheat: bool,
    client: reqwest::Client,
    store: Mutex<Store>,
}

type App = Arc<Node>;

impl Node {
    fn log(&self, msg: impl Display) {
        println!("{}: {msg}", self.name);
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn short(s: &str) -> &str {
    s.get(..8).unwrap_or(s)
}

fn reply(code: StatusCode, body: serde_json::Value) -> Response {
    (code, Json(body)).into_response()
}

fn bad(msg: impl Display) -> Response {
    reply(StatusCode::BAD_REQUEST, json!({ "error": msg.to_string() }))
}

fn ok(status: &str) -> Response {
    reply(StatusCode::OK, json!({ "status": status }))
}

/// Every body is parsed here, so any malformed input is a 400 with `{"error"}`.
fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Response> {
    // Position only: echoing serde's message could reflect an attacker-sized string back.
    serde_json::from_slice(body).map_err(|e| {
        bad(format!(
            "malformed JSON at line {} column {}",
            e.line(),
            e.column()
        ))
    })
}

/// Loads and fully validates the saved chain, or starts one at genesis if there is none.
fn load_chain(path: &std::path::Path) -> Result<(Vec<Block>, Ledger), String> {
    let shown = path.display();
    let chain = match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("{shown} is not a chain ({e}); fix or remove it"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![genesis()],
        Err(e) => return Err(format!("{shown}: {e}")),
    };
    // Stops a tampered chain file being trusted after a restart; the file is left untouched.
    let ledger = validate_chain(&chain, unix_now())
        .map_err(|e| format!("{shown} is invalid ({e}); fix or remove it"))?;
    Ok((chain, ledger))
}

async fn start(cfg: NodeConfig) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), String> {
    // Stops path traversal: a name like "../x" or "/tmp/x" must not put the chain outside home/nodes.
    crate::wallet::check_name(&cfg.name)?;
    let dir = cfg.home.join("nodes").join(&cfg.name);
    let path = dir.join("chain.json");
    let (chain, ledger) = load_chain(&path)?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let store = Store {
        path,
        chain,
        ledger,
        mempool: vec![],
        seen: HashSet::new(),
    };
    store.save()?;
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| format!("listen on {}: {e}", cfg.listen))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| e.to_string())?;
    let app: App = Arc::new(Node {
        name: cfg.name,
        peers: cfg.peers,
        cheat: cfg.cheat,
        client,
        store: Mutex::new(store),
    });
    let router = Router::new()
        .route("/chain", get(get_chain))
        .route("/balance/{addr}", get(get_balance))
        .route("/tx", post(post_tx))
        .route("/block", post(post_block))
        .route("/mine", post(post_mine))
        .with_state(app.clone());
    // Serve before syncing, so peers starting at the same moment can sync from us.
    let server = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, router).await {
            println!("server stopped: {e}");
        }
    });
    let height = app.store.lock().await.chain.len() - 1;
    app.log(format!("listening on {addr}, height {height}"));
    sync(&app).await;
    Ok((addr, server))
}

/// Loads or creates the chain, syncs from peers, then serves forever.
pub async fn run(cfg: NodeConfig) -> Result<(), String> {
    let (_, server) = start(cfg).await?;
    server.await.map_err(|e| e.to_string())
}

/// Same as `run`, but returns the bound address once synced and keeps serving in the background.
pub async fn spawn_for_test(cfg: NodeConfig) -> Result<SocketAddr, String> {
    Ok(start(cfg).await?.0)
}

/// Fetches `/chain` from every peer and adopts the most-work valid one (ties keep ours).
async fn sync(app: &App) {
    let mut best: Option<(u128, Vec<Block>, Ledger, String)> = None;
    for peer in &app.peers {
        let fetched = async {
            let r = app.client.get(format!("{peer}/chain")).send().await?;
            r.error_for_status()?.json::<Vec<Block>>().await
        };
        let chain = match fetched.await {
            Ok(c) => c,
            Err(e) => {
                app.log(format!("peer {peer} unreachable, skipped: {e}"));
                continue;
            }
        };
        let work = total_work(&chain);
        let have = match &best {
            Some((w, ..)) => *w,
            None => total_work(&app.store.lock().await.chain),
        };
        if work <= have {
            continue;
        }
        // Stops adopting a forged or cheating chain: all of it is re-checked from genesis.
        let checked = tokio::task::spawn_blocking(move || {
            validate_chain(&chain, unix_now()).map(|ledger| (chain, ledger))
        })
        .await;
        match checked {
            Ok(Ok((chain, ledger))) => best = Some((work, chain, ledger, peer.clone())),
            Ok(Err(e)) => app.log(format!("rejected chain from {peer}: {e}")),
            Err(e) => app.log(format!("checking chain from {peer} failed: {e}")),
        }
    }
    let Some((work, chain, ledger, peer)) = best else {
        return;
    };
    let mut s = app.store.lock().await;
    // Our chain may have grown while we fetched; only switch to strictly more work.
    if work <= total_work(&s.chain) {
        return;
    }
    let kept: HashSet<&str> = chain
        .iter()
        .flat_map(|b| &b.txs)
        .map(|t| t.signature.as_str())
        .collect();
    let dropped: Vec<Tx> = s
        .chain
        .iter()
        .flat_map(|b| &b.txs)
        .filter(|t| !kept.contains(t.signature.as_str()))
        .cloned()
        .collect();
    let candidates = dropped.into_iter().chain(s.mempool.drain(..)).collect();
    s.chain = chain;
    s.ledger = ledger;
    s.refill_mempool(candidates);
    let height = s.chain.len() - 1;
    let saved = s.save();
    drop(s);
    app.log(format!("adopted chain from {peer}: height {height}"));
    if let Err(e) = saved {
        app.log(e);
    }
}

/// Sends `item` to every peer at once and waits for their answers (logging refusals).
async fn gossip<T: serde::Serialize>(app: &App, path: &str, item: &T, what: &str) {
    let mut set = JoinSet::new();
    for peer in &app.peers {
        let req = app.client.post(format!("{peer}{path}")).json(item);
        let peer = peer.clone();
        set.spawn(async move {
            match req.send().await {
                Ok(r) if r.status().is_success() => None,
                Ok(r) => Some(format!(
                    "{peer} refused: {}",
                    r.text().await.unwrap_or_default()
                )),
                Err(e) => Some(format!("{peer} unreachable: {e}")),
            }
        });
    }
    for msg in set.join_all().await.into_iter().flatten() {
        app.log(format!("gossip {what}: {msg}"));
    }
}

async fn get_chain(State(app): State<App>) -> Json<Vec<Block>> {
    Json(app.store.lock().await.chain.clone())
}

async fn get_balance(State(app): State<App>, UrlPath(addr): UrlPath<String>) -> Response {
    let s = app.store.lock().await;
    let next_nonce = s.pending().next_nonce(&addr);
    let body = json!({ "balance": s.ledger.balance(&addr), "next_nonce": next_nonce });
    reply(StatusCode::OK, body)
}

async fn post_tx(State(app): State<App>, body: Bytes) -> Response {
    let tx: Tx = match parse(&body) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let what = format!("tx {} from {}", tx.amount, short(&tx.from));
    {
        let mut s = app.store.lock().await;
        if s.seen.contains(&tx.signature) {
            return ok("already have");
        }
        // Stops double-spends and replays in the mempool: the tx must apply after every pending tx.
        if let Err(e) = s.pending().apply_tx(&tx) {
            drop(s);
            app.log(format!("rejected {what}: {e}"));
            return bad(e);
        }
        // Only valid txs are marked seen, so a forged copy sent first cannot block the real one.
        s.seen.insert(tx.signature.clone());
        s.mempool.push(tx.clone());
    }
    app.log(format!("accepted {what}"));
    gossip(&app, "/tx", &tx, &what).await;
    ok("accepted")
}

async fn post_block(State(app): State<App>, body: Bytes) -> Response {
    let b: Block = match parse(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let what = format!("block {}", b.index);
    {
        let mut s = app.store.lock().await;
        if s.seen.contains(&b.hash) || s.chain.iter().any(|c| c.hash == b.hash) {
            return ok("already have");
        }
        if s.chain.last().is_some_and(|tip| tip.hash == b.prev_hash) {
            let ledger = match validate_next(&s.ledger, &s.chain, &b, unix_now()) {
                Ok(l) => l,
                Err(e) => {
                    drop(s);
                    app.log(format!("rejected {what} from peer: {e}"));
                    return bad(e);
                }
            };
            let saved = s.extend(b.clone(), ledger);
            drop(s);
            app.log(format!("accepted {what}"));
            if let Err(e) = saved {
                app.log(e);
            }
            gossip(&app, "/block", &b, &what).await;
            return ok("accepted");
        }
    }
    // Stops a junk block (no real proof-of-work) from making us download every peer's chain.
    if b.hash != b.compute_hash() || b.bits < MIN_BITS || !meets_difficulty(&b.hash, b.bits) {
        app.log(format!("rejected {what} from peer: no valid proof-of-work"));
        return bad("block does not extend our tip and has no valid proof-of-work");
    }
    app.log(format!(
        "{what} does not extend our tip; syncing from peers"
    ));
    sync(&app).await;
    let adopted = app
        .store
        .lock()
        .await
        .chain
        .iter()
        .any(|c| c.hash == b.hash);
    if !adopted {
        return bad("block does not extend our tip and no peer has a better chain with it");
    }
    gossip(&app, "/block", &b, &what).await;
    ok("accepted")
}

#[derive(Deserialize)]
struct MineRequest {
    miner: String,
}

async fn post_mine(State(app): State<App>, body: Bytes) -> Response {
    let req: MineRequest = match parse(&body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let miner = req.miner;
    // Stops burning CPU on a block whose reward no key could ever spend (it would be invalid).
    if let Err(e) = crate::chain::decode_address(&miner) {
        return bad(e);
    }
    let (chain, reward, txs) = {
        let s = app.store.lock().await;
        let mut txs = select_txs(&s.ledger, &s.mempool);
        let fees: u64 = txs.iter().map(|t| t.fee).sum();
        let mut reward = block_subsidy(s.chain.len() as u64) + fees;
        if app.cheat {
            // The cheat: an oversized reward plus a payment forged from someone else's account.
            reward = 1_000_000 * UNITS_PER_TESS;
            let victim = s.ledger.balances.keys().find(|a| **a != miner);
            let victim = victim.unwrap_or(&miner).clone();
            txs.push(Tx {
                amount: s.ledger.balance(&victim).max(1),
                nonce: s.ledger.next_nonce(&victim),
                from: victim,
                to: miner.clone(),
                fee: 0,
                signature: "00".repeat(64),
            });
        }
        (s.chain.clone(), reward, txs)
    };
    let who = miner.clone();
    let mined = tokio::task::spawn_blocking(move || mine(&chain, &who, reward, txs, unix_now()));
    let block = match mined.await {
        Ok(b) => b,
        Err(e) => {
            return reply(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            );
        }
    };
    let what = format!("block {}", block.index);
    if app.cheat {
        // Skips its own checks and keeps its own chain clean, so only peers see the bad block.
        app.log(format!("mined cheat {what}, broadcasting without checks"));
        gossip(&app, "/block", &block, &what).await;
        return Json(block).into_response();
    }
    {
        let mut s = app.store.lock().await;
        if s.chain.last().is_none_or(|tip| tip.hash != block.prev_hash) {
            drop(s);
            app.log(format!("discarded mined {what}: chain moved while mining"));
            return reply(
                StatusCode::CONFLICT,
                json!({ "error": "chain moved while mining; block discarded" }),
            );
        }
        let ledger = match validate_next(&s.ledger, &s.chain, &block, unix_now()) {
            Ok(l) => l,
            Err(e) => return reply(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
        let saved = s.extend(block.clone(), ledger);
        drop(s);
        app.log(format!("mined {what} with {} txs", block.txs.len()));
        if let Err(e) = saved {
            app.log(e);
        }
    }
    gossip(&app, "/block", &block, &what).await;
    Json(block).into_response()
}
