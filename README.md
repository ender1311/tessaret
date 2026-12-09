# Tessaret (TESS)

A small proof-of-work cryptocurrency for learning how blockchains work, written in Rust.

**TESS has no value.** There is nothing to buy or sell. Tessaret is a teaching project: you run a few nodes on your own computer, mine coins, send payments, and try to break the rules to see how the network stops you. The nodes are not built for the open internet. Run them on your own machine or a private network only.

## How it works

**Blocks and hashes.** The chain is a list of blocks. Each block stores the hash (a SHA-256 fingerprint) of the block before it. Change anything in an old block and its hash changes, which breaks the link to every block after it.

**Signatures.** An address is a public key (written in base58, like Solana addresses). Only the holder of the matching private key can sign a payment from that address, so nobody can spend coins that aren't theirs.

**Proof-of-work.** To add a block, a miner must find a block whose hash starts with a certain number of zero bits. The only way to find one is to try millions of guesses, so every block costs real work. Rewriting history means redoing that work faster than everyone else combined.

**The network.** Every node keeps its own copy of the chain and checks every block it receives. When copies disagree, each node follows the valid chain with the most total work. A cheater can mine whatever they like, but honest nodes simply refuse invalid blocks.

**Accounts, not coins.** Bitcoin tracks individual unspent coins (UTXOs). Tessaret keeps a simpler balance per address, with a counter (nonce) per sender so an old payment can't be replayed. Ethereum works this way too.

## Supply and rules

Modeled on Bitcoin, shortened so you can watch it happen in one sitting:

| Rule | Tessaret | Bitcoin |
|---|---|---|
| Smallest unit | 1 TESS = 100,000,000 units | 1 BTC = 100,000,000 satoshis |
| Mining reward | starts at 50 TESS, halves every 100 blocks | started at 50 BTC, halves every 210,000 blocks |
| Total supply | capped at about 9,950 TESS | capped at 21 million BTC |
| Fees | each payment can carry a fee, paid to the miner | same |
| Block size | at most 100 payments, highest fee first | limited by block weight |
| Difficulty | adjusts every 10 blocks toward one block per 5 seconds | adjusts every 2,016 blocks toward 10 minutes |
| Timestamps | must beat the median of the last 11 blocks, at most 2 hours ahead | same |

## Quick start

You need macOS or Linux and [Rust](https://rustup.rs) 1.87 or newer (run `rustup update` if you already have it). Then:

```sh
git clone https://github.com/ender1311/tessaret.git
cd tessaret
cargo install --path .
```

That puts a `tessaret` command on your path. Start two nodes, each in its own terminal window:

```sh
tessaret node --name n1 --listen 127.0.0.1:7001 --peers http://127.0.0.1:7002
tessaret node --name n2 --listen 127.0.0.1:7002 --peers http://127.0.0.1:7001
```

n1 will say its peer is unreachable, because n2 isn't running yet. That's expected: n2 finds n1 when it starts.

In a third window, make two wallets, mine, and send a payment:

```sh
tessaret wallet new alice          # prints alice's address
tessaret wallet new bob
ALICE=$(tessaret wallet address alice)
BOB=$(tessaret wallet address bob)

tessaret mine --node http://127.0.0.1:7001 --to $ALICE
tessaret send --node http://127.0.0.1:7002 --from alice --to $BOB --amount 12.5 --fee 0.1
tessaret mine --node http://127.0.0.1:7002 --to $ALICE

tessaret balance --node http://127.0.0.1:7001 $BOB     # 12.5 TESS
tessaret chain --node http://127.0.0.1:7001
```

The payment went to n2, but n1 knows about it too: the nodes share every payment and block. `chain` ends with a supply line:

```
#0 1ee244cb5731 miner  txs 0 bits 0
#1 000005620e61 miner 5sBZH66b txs 0 bits 20
#2 00000be50cc5 miner 5sBZH66b txs 1 bits 20
Supply: 100 of 9949.999989 TESS · next reward 50 TESS · difficulty 20 bits
```

Notice every block hash starts with zeros: that's the proof-of-work.

Data lives in `~/.tessaret/` (wallet keys in `wallets/`, each node's chain in `nodes/<name>/`). Set `TESSARET_HOME` to use another folder. Press Ctrl-C to stop a node; it keeps its chain and picks up where it left off next time, but payments still waiting to be mined are lost. Node logs show amounts in base units: 100,000,000 = 1 TESS.

## Experiment 1: the cheater

Start a third node with `--cheat`. It mines blocks that pay itself 1,000,000 TESS and steal from another account, and sends them to n1 anyway.

```sh
tessaret node --name n3 --listen 127.0.0.1:7003 --peers http://127.0.0.1:7001 --cheat
tessaret mine --node http://127.0.0.1:7003 --to $BOB
```

n3 happily reports its block. Now look at n1's window:

```
n1: rejected block 3 from peer: wrong reward 100000000000000 (must be 5000000000)
```

and `tessaret chain --node http://127.0.0.1:7001` is unchanged. **What it teaches:** nodes don't trust each other. Every node checks every rule for itself, so a cheater's blocks never make it into anyone else's chain, no matter how much work went into them.

## Experiment 2: a network split

Stop n1 and n2, then start them again **without** `--peers`, so they can't hear each other (like a network cable being cut):

```sh
tessaret node --name n1 --listen 127.0.0.1:7001
tessaret node --name n2 --listen 127.0.0.1:7002
```

Mine two blocks on n1 and one on n2. The two chains now disagree:

```sh
tessaret mine --node http://127.0.0.1:7001 --to $ALICE
tessaret mine --node http://127.0.0.1:7001 --to $ALICE
tessaret mine --node http://127.0.0.1:7002 --to $BOB
```

Now heal the split: stop n2 and start it again with n1 as a peer:

```sh
tessaret node --name n2 --listen 127.0.0.1:7002 --peers http://127.0.0.1:7001
```

n2's log shows:

```
n2: adopted chain from http://127.0.0.1:7001: height ...
```

n2 dropped its own block and switched to n1's chain, because n1's has more work. Bob's reward from that dropped block is gone. Had the block held payments, they would go back into n2's waiting list to be mined again. **What it teaches:** when the network disagrees, the chain with the most work wins. That's why exchanges wait for several blocks before they trust a Bitcoin payment: a recent block can still be replaced.

## Experiment 3: catching up

Stop n2. Mine a few blocks on n1. Start n2 again with `--peers http://127.0.0.1:7001`: it loads its saved chain, asks its peers for theirs, checks every block from the start, and catches up. **What it teaches:** a node that was offline doesn't need to trust anyone to rejoin; it re-checks the whole history itself.

## Ideas to try next

- Watch the difficulty change: mine 20 blocks in a row and see `bits` go up in `chain`:
  `for i in $(seq 20); do tessaret mine --node http://127.0.0.1:7001 --to $ALICE; done`
- Mine past block 100 and watch the reward halve.
- Read `src/chain.rs`: every security check has a one-line comment naming the attack it stops.

## License

MIT. See [LICENSE](LICENSE).
