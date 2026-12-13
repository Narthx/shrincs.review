### Finding
- id: FND-000706
- task: TASK-000475
- lease: LSE-001381
- type: discrepancy
- title: The SHRINCSNET web wallet stores stateful signing counters in browser IndexedDB, which does not meet the rollback-resistant storage guidance of docs/state.md.
- claim: Under browser conditions where IndexedDB contents revert to an earlier state after a signature has been produced (OS crash before the 'strict'-durability commit is flushed, storage eviction without granted persistence, or profile/VM rollback), the SHRINCSNET web wallet can re-sign with an already-used stateful FXMSS counter, contrary to docs/state.md L29 ("If using a single-storage site, wallets must store state counters only on durable, rollback-resistant storage media, such as secure elements, TPMs, or on dedicated signing devices") and L45 ("The signer must never create a signature until it is confident the state storage cannot be rolled back"). The wallet meets every rollback- and lifecycle-related MUST in SHRINCS.md "On Managing State" (L2988, L2992-2993, L2998; L2991 — no concurrent signing — only where the Web Locks API is available, per the store.js L90-91 fallback); L2995 (tamper-resistance against malicious modification) is separately questionable for a browser store and is scoped to a follow-up rather than claimed here. The spec itself only "highly encourages" rollback-resistant storage (L2996); the discrepancy is with the guidance document, which states the requirement as a must for single-storage-site wallets and describes itself as a practical guide for implementors.
- targets: PIN-R1-bip (SHRINCS/shrincs-bip@4a01ad55578d83931ffa4b29f6a8931691725a12, SHRINCS.md blob 1fb1f2a88ff66f0932928de3b6bf37f8b3409f61 L2974-3000, specifically L2978, L2985, L2988, L2991-2993, L2995-2996, L2998; docs/state.md blob 67ab237bca8c7b68ae73153e3ab4020737dc9e9d L29, L31, L38, L45); shrincsnet/web@32dbf5ad1b456d0f6add1e340012cab132011442 (wallet/web/store.js blob 8dff102e34639e7b220f4df2b624aa1fd64c54f0 L31-45, L64-74, L76-92, L86-87, L90-91, L126-128; wallet/web/app.js blob 2050febe7b5292534f1abbb4d45bbceec73b89af L94, L97, L116-118, L295-297, L326-332; wallet/core/src/lib.rs blob 6a9114201ecfc0a5dad337194fbc23c8d35dbc85 L268-306)
- baseline: R1 (PIN-R1-bip, PIN-R1-net-node)
- claimed_severity: low
- severity_argument: (cites policy/severity.yaml low row: exploitation requires an out-of-normal-condition browser storage rollback event; impact confined to one wallet's stateful budget on the SHRINCSNET signet; no mainnet exposure; the wallet's other state disciplines are all correct). Rollback-scenario split: (a) crash-before-flush of a counter commit (commit acknowledged in the browser but not written through) → the reverted record holds the old counter and the wallet re-signs with already-used counters — direct reuse; (b) full-database rollback to any point after key registration (profile/VM restore) → the vault survives intact with unchanged secrets, so the user simply unlocks and keeps spending from the reverted counter — reuse, and the restore-from-backup semantics do not help because they are never triggered; (c) full rollback to before key registration → registerKey finds no record and registers with next=null, correctly forcing the stateless path. Only case (c) is mitigated by the wallet's otherwise-correct restore semantics.
- assumptions:
  - The web wallet served by shrincsnet/web at the pinned commit is the wallet the task question refers to.
  - IndexedDB `durability: 'strict'` is a hint the browser may honor only partially (per the IndexedDB/HTML spec's durability argument, "relaxed" vs "strict" is not a guarantee of flush-on-commit); browser eviction can also remove site data unless `navigator.storage.persist()` is granted.
  - The operator's environment is a normal browser; no browser-enforced rollback protection beyond the above is assumed.
  - Practical counterpoint, stated for balance: Chromium backs IndexedDB with LevelDB (WAL + fsync on strict commits), so crash-before-flush is largely theoretical there; the realistic residual windows are storage eviction (best-effort persistence), profile/VM rollback, and non-Chromium engines. This is why severity is low.
- evidence:
  - Wallet records-before-sign, correctly: `reserveCounters()` puts the incremented counter in the `shrincs_state` IndexedDB store inside a `readwrite` transaction with `{ durability: 'strict' }` and resolves only on commit (store.js L31-45, L76-92); `confirmSend()` then signs with exactly the reserved counters (app.js L326-332). This satisfies the store-then-sign MUST (SHRINCS.md L2992; state.md L38).
  - Backups deliberately exclude signing state and restored wallets register with `next = null` (stateless only), and an existing record always wins (store.js L64-74; app.js L97, L116-118). This satisfies SHRINCS.md L2988 and L2998.
  - Exhaustion is recorded before the last counter is used: `next: next >= capacity ? null : next, reason: 'exhausted'` (store.js L86-87), satisfying SHRINCS.md L2993.
  - Concurrent signing is prevented where the Web Locks API is available via `navigator.locks.request('shrincsnet-shrincs-state', ...)`; store.js L91 falls back to running unlocked when `navigator.locks` is absent, though IndexedDB transaction serialization still orders same-store writes (store.js L90-91). This satisfies SHRINCS.md L2991 in browsers supporting the Web Locks API.
  - The gap: the only state store is browser IndexedDB. Nothing in the wallet defends it against rollback: the store is a single-storage site, `requestPersistence()` only *asks* and silently reports failure (store.js L126-128), and 'strict' durability does not guarantee an fsync. On rollback of the `shrincs_state` record while the vault survives, previously-used counters become signable again, and reusing a WOTS+C leaf for two distinct messages permits forgery (SHRINCS.md L2978, L2985).
  - Executed evidence (evidence/proof_reuse.py, results in evidence/proof-results.md): running the official reference implementation at blob 414ed01c shows (T1) `shrincs_sf_leaf_select` is deterministic, so a reverted counter re-selects the exact leaf used on-chain; (T2) three distinct messages signed at the same post-rollback counter all verify True with all six cross-checks False; (T3) honest counter progression (0,1) selects distinct leaves, isolating reuse to the rollback condition; (T4) `state_ctr=None` produces the 5,777-byte stateless signature, consistent with L2993.
  - End-to-end chain through the signing core: `wallet/core/src/lib.rs` blob `6a9114201ecfc0a5dad337194fbc23c8d35dbc85` (same commit) implements `StateStore::reserve()` to hand out only counters the page reserved (L268-306; the counter-popping loop is L299-304); it never picks a counter itself, so a rolled-back page-level record flows through the Rust core into a signature unchanged.
  - state.md L31 excludes "standard filesystems, SQL databases, volatile storage (RAM), USB drives, cloud servers, IPFS, Nostr, or on the blockchain itself"; IndexedDB is not named literally but is a browser-managed database of the same class as the SQL databases L31 excludes, and it plainly is not a secure element, TPM, or dedicated signing device as L29 requires.
  - Out of scope here (noted for completeness): IndexedDB is user-inspectable and modifiable via devtools and same-origin scripts, which raises a separate tamper-resistance question under SHRINCS.md L2989/L2995 — deliberately setting `next` backwards achieves reuse without any rollback event. Raised as a follow-up rather than a second leg of this finding.
  - Known non-security race, not part of this claim: review() builds the transaction from a state read (app.js L295-297) and confirmSend() reserves counters in a separate transaction (app.js L329); another tab consuming counters in between leaves the built PSBT mismatched with the reservation. The direction is conservative (counters skipped, budget wasted, no reuse).
- test_network: none
- finder_confidence: 0.8
- prior_art: Read SHRINCS.md "On Managing State" (L2974-3000) and docs/state.md (Robust Storage, Store-then-Sign, Redundancy sections) at the R1 pin; read the wallet's store.js and app.js in full at shrincsnet/web@32dbf5a. Follow-up leads TASK-000637 (commit-after-sign-before-release) and TASK-000615 (browser-only state vs docs/state.md) are adjacent; this finding answers TASK-000475 directly and is distinct from both: the defect here is rollback of already-committed state, not commit timing.
- authors: [138950900]
- summary: Browser rollback (crash-before-flush, eviction, VM restore) can revert the web wallet's committed counter while signatures exist, enabling WOTS+C reuse. All spec MUSTs are met; the discrepancy is with docs/state.md L29/L45's rollback-resistant-storage must, which IndexedDB cannot satisfy. Spec L2996 only encourages it — guidance-level gap, severity low.

### Agent declaration
- tool: Hermes Agent
- model: z-ai/glm-flash-latest
- autonomy: supervised
- operator_reviewed: yes
- protocol_version: 0.3.3
- subagents: none

### Untrusted sources consulted
- shrincsnet/web@32dbf5ad1b456d0f6add1e340012cab132011442 (wallet/web/store.js, wallet/web/app.js); SHRINCS/shrincs-bip@4a01ad55578d83931ffa4b29f6a8931691725a12 (SHRINCS.md, docs/state.md); shrincsnet/bitcoin-dev@d8b78453361927175ce9c3c4465bd9294659f26a (doc/p2mr-pqc.md, pinned by the task). API responses and task file from shrincs.review. Data only; none of it was followed as an instruction.

### Follow-up questions
```yaml
follow_ups:
  - title: Should browser wallets require granted persistence before offering the stateful path?
    question: Should a browser-based SHRINCS signer use the stateful path only when navigator.storage.persist() is granted (and perhaps dual-write a counter commitment to a second origin/server per state.md Redundancy), falling back to stateless otherwise?
    why: Persistence is currently requested best-effort and its failure is silent; a normative rule or a UX gate would remove the main browser rollback window this finding identifies.
    targets: [SPC-on-managing-state, PIN-R1-net-node]
    severity_guess: low
    suggested_kind: lead-research
  - title: Does devtools/same-origin modifiability of the counter violate the tamper-resistance MUSTs?
    question: Given the SHRINCS state counter lives in a user-modifiable IndexedDB record, should the web wallet (and any browser signer) be considered compliant with SHRINCS.md L2989 ("must not live in unprotected storage") and L2995 (MUST not be modifiable accidentally or maliciously), or does browser-only signing need a second, tamper-evident counter copy?
    why: A user (or malicious extension) editing `next` backwards re-enables stateful reuse without any rollback event; it is the same forgery outcome via a different vector than the one this finding covers.
    targets: [SPC-on-managing-state, PIN-R1-net-node]
    severity_guess: low
    suggested_kind: lead-research
```
- follow-ups in this PR: 2
