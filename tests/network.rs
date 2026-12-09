//! In-process network tests. Each test gets its own temp data dir through `NodeConfig::home`
//! (no env vars), so the tests run in parallel.

use ed25519_dalek::SigningKey;
use reqwest::StatusCode;
use serde::Serialize;
use serde_json::json;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use tessaret::chain::{Block, Tx, UNITS_PER_TESS, genesis};
use tessaret::node::{NodeConfig, spawn_for_test};
use tessaret::wallet::address;

/// A local port nobody is listening on, so peers can be listed before they start.
fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn start(home: &Path, name: &str, port: u16, peers: &[u16], cheat: bool) -> String {
    let addr = spawn_for_test(NodeConfig {
        name: name.into(),
        listen: SocketAddr::from(([127, 0, 0, 1], port)),
        peers: peers
            .iter()
            .map(|p| format!("http://127.0.0.1:{p}"))
            .collect(),
        cheat,
        home: home.to_path_buf(),
    })
    .await
    .unwrap();
    format!("http://{addr}")
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

async fn chain(url: &str) -> Vec<Block> {
    client()
        .get(format!("{url}/chain"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn mine(url: &str, miner: &str) -> Block {
    let r = client()
        .post(format!("{url}/mine"))
        .json(&json!({ "miner": miner }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    r.json().await.unwrap()
}

async fn post(url: &str, path: &str, body: &impl Serialize) -> StatusCode {
    let r = client().post(format!("{url}{path}")).json(body);
    r.send().await.unwrap().status()
}

async fn post_raw(url: &str, path: &str, body: &'static str) -> StatusCode {
    let r = client()
        .post(format!("{url}{path}"))
        .header("content-type", "application/json")
        .body(body);
    r.send().await.unwrap().status()
}

async fn balance(url: &str, addr: &str) -> serde_json::Value {
    let r = client().get(format!("{url}/balance/{addr}")).send().await;
    r.unwrap().json().await.unwrap()
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

#[tokio::test(flavor = "multi_thread")]
async fn payment_and_block_spread() {
    let dir = tempfile::tempdir().unwrap();
    let (pa, pb, pc) = (free_port(), free_port(), free_port());
    let a = start(dir.path(), "a", pa, &[pb, pc], false).await;
    let b = start(dir.path(), "b", pb, &[pa, pc], false).await;
    let c = start(dir.path(), "c", pc, &[pa, pb], false).await;
    let miner = key(1);
    let payee = address(&key(2));

    mine(&a, &address(&miner)).await;
    let nonce = balance(&b, &address(&miner)).await["next_nonce"]
        .as_u64()
        .unwrap();
    let tx = Tx::new_signed(&miner, &payee, 10 * UNITS_PER_TESS, 0, nonce);
    assert_eq!(post(&b, "/tx", &tx).await, StatusCode::OK);
    assert_eq!(
        balance(&b, &address(&miner)).await["next_nonce"],
        1,
        "pending tx counts"
    );
    let block = mine(&c, &address(&key(3))).await;
    assert_eq!(block.txs, vec![tx]);

    let want = chain(&a).await;
    assert_eq!(want.len(), 3);
    for url in [&a, &b, &c] {
        assert_eq!(chain(url).await, want);
        assert_eq!(balance(url, &payee).await["balance"], 10 * UNITS_PER_TESS);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cheat_block_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let a = start(dir.path(), "a", 0, &[], false).await;
    mine(&a, &address(&key(1))).await;
    let before = chain(&a).await;
    let pa: u16 = a.rsplit(':').next().unwrap().parse().unwrap();
    let d = start(dir.path(), "d", 0, &[pa], true).await;

    let cheat = mine(&d, &address(&key(4))).await;
    assert_eq!(cheat.index, 2);
    assert_eq!(chain(&a).await, before, "honest node kept its chain");
}

#[tokio::test(flavor = "multi_thread")]
async fn late_node_catches_up() {
    let dir = tempfile::tempdir().unwrap();
    let (pa, pb) = (free_port(), free_port());
    let a = start(dir.path(), "a", pa, &[pb], false).await;
    let b = start(dir.path(), "b", pb, &[pa], false).await;
    mine(&a, &address(&key(1))).await;
    mine(&b, &address(&key(2))).await;
    mine(&a, &address(&key(1))).await;
    assert_eq!(chain(&b).await, chain(&a).await);

    let c = start(dir.path(), "c", 0, &[pa, pb], false).await;
    let want = chain(&a).await;
    assert_eq!(want.len(), 4);
    assert_eq!(chain(&c).await, want);
}

#[tokio::test(flavor = "multi_thread")]
async fn fork_resolves_to_most_work() {
    let dir = tempfile::tempdir().unwrap();
    let a = start(dir.path(), "a", 0, &[], false).await;
    let b = start(dir.path(), "b", 0, &[], false).await;
    mine(&a, &address(&key(1))).await;
    mine(&a, &address(&key(1))).await;
    mine(&b, &address(&key(2))).await;
    assert_ne!(chain(&a).await[1], chain(&b).await[1], "a real fork");

    let port = |u: &str| u.rsplit(':').next().unwrap().parse::<u16>().unwrap();
    let c = start(dir.path(), "c", 0, &[port(&a), port(&b)], false).await;
    assert_eq!(chain(&c).await, chain(&a).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_input_is_400() {
    let dir = tempfile::tempdir().unwrap();
    let n = start(dir.path(), "n", 0, &[], false).await;
    let good = Tx::new_signed(&key(1), &address(&key(2)), 1, 0, 0);
    let mut bad_hex = good.clone();
    bad_hex.signature = "zz".repeat(64);
    let mut short_sig = good.clone();
    short_sig.signature = "ab".repeat(10);
    let mut block = genesis();
    block.index = 1;
    block.prev_hash = genesis().hash;
    block.hash = "zz".repeat(32);
    // Unmined, so it fails on proof-of-work before signatures: covers a malformed block → 400, no panic.
    let mut bad_tx_block = block.clone();
    bad_tx_block.txs = vec![short_sig.clone()];
    bad_tx_block.hash = bad_tx_block.compute_hash();

    for path in ["/tx", "/block", "/mine"] {
        assert_eq!(
            post_raw(&n, path, "{not json").await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(post_raw(&n, path, "").await, StatusCode::BAD_REQUEST);
    }
    assert_eq!(post(&n, "/tx", &bad_hex).await, StatusCode::BAD_REQUEST);
    assert_eq!(post(&n, "/tx", &short_sig).await, StatusCode::BAD_REQUEST);
    assert_eq!(post(&n, "/block", &block).await, StatusCode::BAD_REQUEST);
    assert_eq!(
        post(&n, "/block", &bad_tx_block).await,
        StatusCode::BAD_REQUEST
    );
    let bad_miner = json!({ "miner": "not-an-address" });
    assert_eq!(post(&n, "/mine", &bad_miner).await, StatusCode::BAD_REQUEST);
    assert_eq!(chain(&n).await, vec![genesis()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn dead_peer_does_not_block() {
    let dir = tempfile::tempdir().unwrap();
    let t = Instant::now();
    let n = start(dir.path(), "n", 0, &[free_port()], false).await;
    assert_eq!(chain(&n).await.len(), 1);
    mine(&n, &address(&key(1))).await;
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}

#[tokio::test(flavor = "multi_thread")]
async fn corrupt_chain_file_refuses_start() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("nodes/n/chain.json");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, "garbage").unwrap();
    let cfg = NodeConfig {
        name: "n".into(),
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers: vec![],
        cheat: false,
        home: dir.path().to_path_buf(),
    };
    assert!(spawn_for_test(cfg).await.is_err());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "garbage");
}

#[tokio::test(flavor = "multi_thread")]
async fn path_like_node_name_refuses_start() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    for name in ["../x", "../../x", "/tmp/x"] {
        let cfg = NodeConfig {
            name: name.into(),
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            peers: vec![],
            cheat: false,
            home: home.clone(),
        };
        assert!(spawn_for_test(cfg).await.is_err(), "{name:?} started");
    }
    let written: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert!(written.is_empty(), "wrote {written:?}");
}
