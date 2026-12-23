# Conditional Stack Lens: Smart Contracts (Solidity) & WebAssembly / WASI

**Trigger**: Activated by `recon-mapper` when Solidity contracts (`*.sol`, `foundry.toml`, `hardhat.config.*`) OR WebAssembly / WASI modules (`*.wat`, `*.wasm`, `wasm-bindgen`, `wasmtime`, `wasmer`, Emscripten) exist in the repository.  
**Standards Grounding**: 50 Semgrep Solidity Security Rules · OWASP WSTG Ch.17 (`WebAssembly_Testing`)

---

## 1. Solidity Smart Contract Security Audit Checklist

1. **Reentrancy — Classic & Read-Only (CRITICAL)**:
   - **Checks-Effects-Interactions (CEI)**: Flag any external call (`.call{value: ...}`, `.transfer`, ERC-677/721/777 `safeTransferFrom` / `tokensReceived` hooks) occurring *before* internal state updates (balances, debt, shares) without `ReentrancyGuard` (`nonReentrant`).
   - **Read-Only Reentrancy**: Flag protocols consuming on-chain view functions (`get_virtual_price`, `getPoolTokens`, `getRate` on Curve/Balancer/Compound integrations) without checking the target pool's reentrancy lock — an attacker re-entering during a withdrawal observes stale/manipulated LP pricing!
2. **Access Control & Privileged Operations (CRITICAL)**:
   - Flag unprotected `selfdestruct` (`accessible-selfdestruct`), public/unrestricted `mint`/`burn`/`transfer`/`sweepToken` (`erc20-public-burn`, `compound-sweeptoken-not-restricted`), missing `onlyOwner`/role modifiers on proxy `initialize()` or `upgradeTo()`, and `tx.origin` used for authentication (phishing via intermediary contract — require `msg.sender`).
3. **Arbitrary External Calls & `delegatecall` (CRITICAL)**:
   - Flag `delegatecall` to any user-controlled or unverified target address (`delegatecall-to-arbitrary-address` — executes attacker code in caller's storage context!) and arbitrary low-level `.call(userData)` or `transferFrom(userControlledFrom, ...)` letting callers drain approved allowances (`arbitrary-send-erc20`, `erc721-arbitrary-transferfrom`).
4. **ABI Encoding, Signature & Randomness Flaws (HIGH)**:
   - **Hash Collision (`encode-packed-collision`)**: Flag `keccak256(abi.encodePacked(a, b))` when ≥ 2 arguments are dynamic types (`string`, `bytes`, arrays) — `"ab" + "c"` collides with `"a" + "bc"`. Fix: use `abi.encode(...)`.
   - **Signature Replay / Malleability**: Verify EIP-712 domain separator (`chainId`, `verifyingContract`), per-user `nonce`, expiry deadline, `ecrecover(...) != address(0)` check, and OpenZeppelin `ECDSA.recover` (rejects high-`s` malleable signatures).
   - **Predictable Randomness (`incorrect-use-of-blockhash`)**: Flag `block.timestamp`, `blockhash`, or `prevrandao` used for high-value lotteries/NFT traits/gaming outcomes (miner/validator manipulable — require VRF).
5. **Arithmetic, Rounding & Oracle Safety (HIGH/MEDIUM)**:
   - Check `unchecked { ... }` blocks and Solidity `<0.8.0` for overflow/underflow; check division-before-multiplication precision loss, ERC-4626 vault first-depositor inflation attacks, unchecked ERC-20 `transfer`/`approve` return values (use `SafeERC20`), and spot AMM price manipulation (require TWAP/Chainlink with staleness + sequencer uptime checks).

---

## 2. WebAssembly (Wasm) & WASI Host-Boundary Security (`WSTG-WASM-01`–`06`)

1. **Host-Boundary & WASI Capability Isolation (`WSTG-WASM-05`, CRITICAL/HIGH)**:
   - Audit host runtime configuration (`wasmtime`, `wasmer`, `wazero`, Node WASI, browser JS glue):
     - Verify **preopened directories** (`--dir`, `preopen_dir`) expose ONLY a dedicated sandboxed directory — NEVER `/` or host secrets, and enforce canonical path containment.
     - Verify network/socket, environment variable (`inherit_env()` leaks host API keys into untrusted Wasm!), and stdin/stdout/args capabilities are explicitly allowlisted (never `inherit_env()` for untrusted modules!).
   - Audit every **host-imported function** exposed to the Wasm guest as a privileged syscall boundary (validate pointer bounds, lengths, UTF-8 validity, and caller authorization on the host side).
2. **Linear Memory Safety Inside C/C++/Unsafe-Rust Guests (`WSTG-WASM-04`)**:
   - Wasm isolates the guest from host memory, but **inside linear memory** classic heap/stack overflows, use-after-free, and function-table (`call_indirect`) corruption STILL corrupt adjacent guest state (e.g., overwriting auth flags, keys, or JS-bridged DOM strings!).
   - Inspect JS ↔ Wasm glue (`emscripten`, `wasm-bindgen`) for unescaped strings returned from Wasm written directly to `innerHTML`/`eval` (Wasm-to-DOM XSS).
3. **Resource Exhaustion & Concurrency (`WSTG-WASM-06`)**:
   - Untrusted/user-supplied Wasm modules executed server-side MUST enforce **fuel/gas metering** or **epoch interruption timeouts** AND explicit **max linear memory / table limits** so an infinite loop or `memory.grow` loop cannot DoS the host runtime.
   - When `SharedArrayBuffer` + Atomics are enabled, audit for cross-thread TOCTOU races and verify COOP/COEP headers are scoped appropriately.
