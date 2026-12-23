# GitHub Reputation Badge: contracts

A soulbound ERC-721 that records a GitHub account's reputation score on-chain. The contract never calls GitHub. It checks an EIP-712 signature from an off-chain scorer.

```
wallet ──(username)──▶ kernel: does this wallet control the account? score it, sign it
wallet ◀──(attestation + signature)── kernel
wallet ──claim(attestation, signature)──▶ ReputationBadge: verify, mint or refresh
```

Used with [github-reputation-kernel](https://github.com/drimescodes/github-reputation-kernel) and [reputation-frontend](https://github.com/drimescodes/reputation-frontend).

## What `claim()` checks

| Attack | Defence |
|---|---|
| Forged or edited score | ECDSA recovery over every field must return `attestor` |
| Someone else submits your attestation | `wallet` must be `msg.sender` |
| Replay, including after a burn | `issuedAt` must be newer than the last one used for that GitHub account |
| Replay on another chain or deployment | EIP-712 domain binds `chainId` and the contract address |
| Hoarding old good scores | 15-minute `deadline`, set by the kernel |
| Username rename or re-registration | Badges are keyed by GitHub's numeric id |
| JSON/SVG injection through the username | Only GitHub's own username characters are accepted |
| Reentrancy | `_mint`, so there is no external call |

One badge per wallet and one per GitHub account. Burning a badge lets the account move to another wallet.

**What you still have to trust:** the attestor key. Whoever holds it can sign any score. The owner can rotate it with `setAttestor`, and a multi-signer threshold would be the next step.

## v1 and v2

`src/Sample.sol` and `src/TokenAuthority.sol` are v1, built on [KRNL](https://krnl.xyz), where a TokenAuthority contract on Oasis Sapphire signed the kernel's result. The KRNL testnet endpoint it relied on stopped responding, so v2 (`src/ReputationBadge.sol`) verifies the scorer's signature directly.

v2 also fixes two v1 problems: nothing proved the caller owned the GitHub account, and token ids started at 0, which the contract also used to mean "no badge", so the first user could mint twice. The id fix is applied to `Sample.sol` here, but the v1 contract already on Sepolia still has it.

## Develop

```bash
git clone --recurse-submodules https://github.com/drimescodes/github-reputation-nft
npm install
forge test
```

## Deploy

```bash
anvil   # in another terminal, for a local chain
ATTESTOR_ADDRESS=0x... forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --account <keystore> --broadcast
```
