//! `tessaret` command-line client: run a node, manage wallets, send, mine, inspect the chain.

use serde_json::{Value, json};
use std::time::Duration;
use tessaret::chain::{Block, Tx, UNITS_PER_TESS, block_subsidy, max_supply, next_bits};
use tessaret::node::{NodeConfig, run};
use tessaret::wallet;

const USAGE: &str = "usage:
  tessaret node --name N [--listen ADDR] [--peers URL,URL] [--cheat]
  tessaret wallet new <name>
  tessaret wallet address <name>
  tessaret send --node URL --from <wallet> --to <address> --amount TESS [--fee TESS]
  tessaret mine --node URL --to <address>
  tessaret balance --node URL <address>
  tessaret chain --node URL";

/// Parses a TESS amount ("12.5") into base units without floats; at most 8 decimals.
fn parse_tess(s: &str) -> Result<u64, String> {
    let bad = || format!("bad amount {s:?} (digits with up to 8 decimals)");
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    let digits = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
    if (whole.is_empty() && frac.is_empty()) || !digits(whole) || !digits(frac) || frac.len() > 8 {
        return Err(bad());
    }
    let whole: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| bad())?
    };
    let frac: u64 = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<8}").parse().map_err(|_| bad())?
    };
    whole
        .checked_mul(UNITS_PER_TESS)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(bad)
}

/// Base units to TESS text: up to 8 decimals, trailing zeros trimmed.
fn format_tess(units: u64) -> String {
    let (w, f) = (units / UNITS_PER_TESS, units % UNITS_PER_TESS);
    if f == 0 {
        return w.to_string();
    }
    format!("{w}.{f:08}").trim_end_matches('0').to_string()
}

fn short(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Value of `--flag value`, if present. A flag with no value is a usage error (`Err("")`).
fn flag(args: &[String], name: &str) -> Result<Option<String>, String> {
    let Some(i) = args.iter().position(|a| a == name) else {
        return Ok(None);
    };
    match args.get(i + 1) {
        Some(v) if !v.starts_with("--") => Ok(Some(v.clone())),
        _ => Err(String::new()),
    }
}

/// `--node` without a trailing slash, so `{node}/chain` never becomes `//chain`.
fn node_url(args: &[String]) -> Result<String, String> {
    need(args, "--node").map(|n| n.trim_end_matches('/').to_string())
}

fn need(args: &[String], name: &str) -> Result<String, String> {
    flag(args, name)?.ok_or_else(String::new)
}

/// Sends the request and returns the JSON body, or the node's `error` text.
async fn call(req: reqwest::RequestBuilder) -> Result<Value, String> {
    let resp = req.send().await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| e.to_string())?;
    let body = serde_json::from_str::<Value>(&text);
    if !status.is_success() {
        return Err(match body.as_ref().ok().and_then(|b| b["error"].as_str()) {
            Some(msg) => msg.into(),
            None => format!("node replied {status}: {}", short(text.trim(), 200)),
        });
    }
    body.map_err(|e| format!("bad reply from node: {e}"))
}

fn client(secs: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(secs))
        .build()
        .map_err(|e| e.to_string())
}

async fn get_balance(node: &str, addr: &str) -> Result<(u64, u64), String> {
    let v = call(client(30)?.get(format!("{node}/balance/{addr}"))).await?;
    match (v["balance"].as_u64(), v["next_nonce"].as_u64()) {
        (Some(b), Some(n)) => Ok((b, n)),
        _ => Err("bad balance reply from node".into()),
    }
}

async fn dispatch(args: Vec<String>) -> Result<(), String> {
    let home = wallet::home();
    match args.first().map(String::as_str) {
        Some("node") => {
            let listen = flag(&args, "--listen")?.unwrap_or_else(|| "127.0.0.1:7001".into());
            let cfg = NodeConfig {
                name: need(&args, "--name")?,
                listen: listen
                    .parse()
                    .map_err(|e| format!("bad --listen {listen:?}: {e}"))?,
                peers: flag(&args, "--peers")?
                    .map(|p| {
                        p.split(',')
                            .filter(|s| !s.is_empty())
                            .map(|s| s.trim_end_matches('/').to_string())
                            .collect()
                    })
                    .unwrap_or_default(),
                cheat: args.iter().any(|a| a == "--cheat"),
                home,
            };
            run(cfg).await
        }
        Some("wallet") => match (args.get(1).map(String::as_str), args.get(2)) {
            (Some("new"), Some(name)) => {
                let key = wallet::create(&home, name)?;
                println!("Address: {}", wallet::address(&key));
                println!(
                    "Saved to {}",
                    home.join("wallets").join(format!("{name}.key")).display()
                );
                Ok(())
            }
            (Some("address"), Some(name)) => {
                println!("{}", wallet::address(&wallet::load(&home, name)?));
                Ok(())
            }
            _ => Err(String::new()),
        },
        Some("send") => {
            let node = node_url(&args)?;
            let from = need(&args, "--from")?;
            let to = need(&args, "--to")?;
            let amount = parse_tess(&need(&args, "--amount")?)?;
            let fee = flag(&args, "--fee")?.map_or(Ok(0), |f| parse_tess(&f))?;
            let key = wallet::load(&home, &from)?;
            let (_, nonce) = get_balance(&node, &wallet::address(&key)).await?;
            let tx = Tx::new_signed(&key, &to, amount, fee, nonce);
            call(client(30)?.post(format!("{node}/tx")).json(&tx)).await?;
            println!(
                "Sent {} TESS to {}… (fee {} TESS)",
                format_tess(amount),
                short(&to, 8),
                format_tess(fee)
            );
            Ok(())
        }
        Some("mine") => {
            let node = node_url(&args)?;
            let to = need(&args, "--to")?;
            let v = call(
                client(120)?
                    .post(format!("{node}/mine"))
                    .json(&json!({ "miner": to })),
            )
            .await?;
            let b: Block =
                serde_json::from_value(v).map_err(|e| format!("bad block from node: {e}"))?;
            println!(
                "Mined block #{} {} reward {} TESS, {} payments",
                b.index,
                short(&b.hash, 12),
                format_tess(b.reward),
                b.txs.len()
            );
            Ok(())
        }
        Some("balance") => {
            let node = node_url(&args)?;
            // The address is the first argument that is not a flag or a flag's value.
            let addr = args[1..]
                .iter()
                .enumerate()
                .find(|(i, a)| !a.starts_with("--") && (*i == 0 || args[*i] != "--node"))
                .map(|(_, a)| a.clone())
                .ok_or("missing address")?;
            println!("{} TESS", format_tess(get_balance(&node, &addr).await?.0));
            Ok(())
        }
        Some("chain") => {
            let node = node_url(&args)?;
            let v = call(client(30)?.get(format!("{node}/chain"))).await?;
            let chain: Vec<Block> =
                serde_json::from_value(v).map_err(|e| format!("bad chain from node: {e}"))?;
            for b in &chain {
                println!(
                    "#{} {} miner {} txs {} bits {}",
                    b.index,
                    short(&b.hash, 12),
                    short(&b.miner, 8),
                    b.txs.len(),
                    b.bits
                );
            }
            let mined = chain
                .iter()
                .skip(1)
                .map(|b| block_subsidy(b.index))
                .fold(0u64, u64::saturating_add);
            println!(
                "Supply: {} of {} TESS · next reward {} TESS · difficulty {} bits",
                format_tess(mined),
                format_tess(max_supply()),
                format_tess(block_subsidy(chain.len() as u64)),
                next_bits(&chain)
            );
            Ok(())
        }
        _ => Err(String::new()),
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(args).await {
        Ok(()) => {}
        // An empty error means "unknown command or missing arguments".
        Err(e) if e.is_empty() => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_amounts() {
        assert_eq!(parse_tess("12.5"), Ok(1_250_000_000));
        assert_eq!(parse_tess("0.00000001"), Ok(1));
        assert_eq!(parse_tess("7"), Ok(700_000_000));
        assert_eq!(parse_tess("184467440737.09551615"), Ok(u64::MAX));
        assert!(parse_tess("184467440737.09551616").is_err());
        for bad in [
            "1.000000001",
            "-1",
            "",
            ".",
            "1.2.3",
            "99999999999999999999",
            "abc",
        ] {
            assert!(parse_tess(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn flags_need_values() {
        let args = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        assert_eq!(
            flag(&args("chain --node x"), "--node"),
            Ok(Some("x".into()))
        );
        assert_eq!(flag(&args("chain"), "--node"), Ok(None));
        assert_eq!(flag(&args("chain --node"), "--node"), Err(String::new()));
        assert_eq!(
            flag(&args("send --fee --to b"), "--fee"),
            Err(String::new())
        );
        assert_eq!(need(&args("chain"), "--node"), Err(String::new()));
    }

    #[test]
    fn node_url_drops_trailing_slash() {
        let args = ["chain", "--node", "http://127.0.0.1:7001/"].map(String::from);
        assert_eq!(node_url(&args), Ok("http://127.0.0.1:7001".into()));
    }

    #[test]
    fn format_amounts() {
        assert_eq!(format_tess(1_250_000_000), "12.5");
        assert_eq!(format_tess(5_000_000_000), "50");
        assert_eq!(format_tess(1), "0.00000001");
        assert_eq!(format_tess(0), "0");
    }
}
