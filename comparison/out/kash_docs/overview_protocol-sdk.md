> ## Documentation Index
> Fetch the complete documentation index at: https://docs.kash.bot/llms.txt
> Use this file to discover all available pages before exploring further.

# Protocol SDK — overview

> @kashdao/protocol-sdk — non-custodial TypeScript SDK for the Kash market program on Solana. Bring your own RPC and signer.

`@kashdao/protocol-sdk` is the **direct-to-chain** TypeScript SDK for
Kash. Its `@kashdao/protocol-sdk/solana` entry point talks straight to
the Kash market program on Solana mainnet-beta: no ZeroID backend and no
REST API in the trade path, no ZeroID-held keys, no ZeroID-sponsored fees.

If you want a hosted, API-key-authed integration (the fastest path to a
first trade), use the [REST API](https://docs.kash.bot/developer-docs/rest-api/overview.md) and
[`@kashdao/sdk`](https://docs.kash.bot/developer-docs/rest-api/sdks/typescript) instead. This
SDK is for builders who run their own signing infrastructure: market
makers, trading bots, AI agents and on-chain UIs.

## Trust model

The package never holds keys, never sponsors fees and never contacts
ZeroID-hosted infrastructure. You bring the RPC endpoint (or a
`Connection`), the signer and the funded self-custodial wallet. It builds
`TransactionInstruction`s for the market program, asks your signer to
sign, and sends through your RPC. ZeroID sees only what lands on chain.

## Install

```bash theme={null}
npm install @kashdao/protocol-sdk @solana/web3.js @coral-xyz/anchor @solana/spl-token bn.js
```

The four Solana packages are peer dependencies, so the SDK uses the
versions already in your tree (`@solana/web3.js` ^1.98, `@coral-xyz/anchor`
^0.32.1, `@solana/spl-token` ^0.4.9, `bn.js` ^5.2.1). Requires Node.js 22
or later.

## Supported clusters

| Cluster | `cluster` | Market program | USDC mint |
| - | - | - | - |
| **mainnet-beta** | `'mainnet-beta'` | `Jr8Bd8efPfNYHW65vZrVzeLbYkzy1oo3QB3i8cYdDcy` | `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` |
| devnet | `'devnet'` | `J3tSyyhaeokZc9VnogXR9anQMeA9FjKn8fnnjrLTkuN5` | `6xNqPRTd9V71N8KBp1X3x87rEA2sLiLsDqU7gQ4MuwBe` (test stand-in) |

`mainnet-beta` is the default. `getSolanaDeployment(cluster)` returns the
addresses, and `createSolanaClient({ cluster: { programId, usdcMint } })`
targets an unlisted deployment such as a local validator.

## Client surface

`createSolanaClient({ connection })` (or `{ rpcUrl }`) returns a client
with four namespaces:

| Method | What it does |
| - | - |
| `markets.get(ref)` | Decoded market: status (`active` / `frozen` / `resolved` / `cancelled`), prices, probabilities |
| `markets.quoteBuy` / `quoteSell` / `quoteRedeem` | Exact quotes from the program's own integer curve |
| `account.position` / `positions` / `usdcBalance` | Position balances and the self-custodial wallet's USDC balance |
| `protocol.config` / `template` / `templates` | Program config and market templates |
| `trades.buildBuy` / `buildSell` / `buildRedeem` / `buildRedeemCancelled` / `buildOpenPosition` / `buildClosePosition` | A plan: the instructions plus the bounds they encode |
| `trades.simulate(plan, { payer })` / `trades.send(plan, { signer })` | Simulate unsigned, or sign, send and confirm |
| `trades.buy` / `sell` / `redeem` / `redeemCancelled` / `openPosition` / `closePosition` | Build and send in one call, with the signer as trader |

The low-level instruction builders (`buyInstruction`, `sellInstruction`,
`redeemInstruction`, …) and PDA derivations (`kashMarketPdas`) are
exported too, for composing your own transactions.

## Key concepts

* **Market references.** A market is named by its numeric id (`12n`) or
  its market account address. The REST API's `contractAddress` for a
  Solana market is that account address, so you can pass it straight
  to `markets.get`.
* **Amounts.** USDC is an atomic `bigint` with 6 decimals
  (`1_000_000n` = 1 USDC). Outcome balances are a WAD `bigint` with 18
  decimals (`10n ** 18n` = 1 token).
* **Positions are not SPL tokens.** The program keeps each position as a
  balance in a position account (one per market, owner and outcome).
  `buildBuy` opens that account in the same transaction when it is
  missing, and `closePosition` reclaims its rent once it is empty.
* **Slippage is mandatory.** Every trade takes `maxSlippageBps` (a floor
  derived from a fresh quote) or an explicit floor
  (`minTokensOutWad` / `minAmountOutUsdc`).
* **Signers.** `keypairSigner(keypair)` for bots and scripts;
  `walletAdapterSigner(wallet)` for `@solana/wallet-adapter`, Phantom or
  any self-custodial wallet exposing `publicKey` and `signTransaction`. Pass `feePayer`
  to sponsor fees and rent from a second signer.

## Where to next

> [card] [Quickstart](https://docs.kash.bot/developer-docs/protocol-sdk/quickstart.md)
>
> Read a market, quote it, then buy, sell and redeem from a keypair.

> [card] [Error handling](https://docs.kash.bot/developer-docs/protocol-sdk/error-handling.md)
>
> Typed errors, retry semantics, and what to do when a send's outcome is unknown.

> [card] [Python SDK](https://docs.kash.bot/developer-docs/protocol-sdk-python/overview.md)
>
> The same program and trust model, in Python.

> [card] [Source](https://github.com/KashDAO/protocol-sdk-typescript)
>
> `KashDAO/protocol-sdk-typescript` on GitHub, with runnable examples.


This documentation is built and hosted on [Mintlify](https://mintlify.com), a developer documentation platform.