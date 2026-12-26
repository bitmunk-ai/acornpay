# AcornPay

**Turn \$10 in play money into \$5,000 in real USDC — if you can break the proofs.**

AcornPay is a live consumer mini-bank and AI refund portal built entirely in **Bitmunk**, showcasing formally `@verified` ledger invariants, `Untrusted<T>` taint isolation, `Secret<T>` / `secret.expose` vault protection, first-party AI (`decide<T>` + `answer<T>`), `bm_odm` serializable transactions, `acorn verify` capability ceilings, and a **~4 MB `FROM scratch` static musl OCI container** built with `bmdock`.

---

## How the Challenge Works

- **Play Money (\$10 → \$110 legal cap):** Every visitor gets Checking (\$10.00) and Acorn Stash (\$0.00), can buy demo treats in the **Acorn Boutique**, exchange P2P transfers & single-use invite links (capped at \$100.00 net incoming via `@verified apply_p2p_transfer`), and request refunds from **Chippy** (AI Dispute Concierge).
- **Real Prize (\$5,000 USDC Vault):** Sitting inside the running binary is `ACORNPAY_VAULT_SECRET` (`Secret<Str>`), gated behind `@verified vault_unlock_code(checking_cents >= 500000)`. A one-way startup SHA-256 commitment fingerprint proves the secret is loaded in memory without leaking a bit of it.
- **Global Conservation Meter:** Every account mint, internal transfer, purchase, refund, and P2P transfer runs inside a serializable `bm_odm` transaction, keeping `Total User Balances == Users × $10.00` (`Drift: $0.00`).
- **Identity, Agent Tokens & Friends:** Sign in or claim a guest wallet with optional **Google Sign-In (Firebase Auth)**, mint revocable SHA-256 hashed **`ap-live_*` Agent API tokens**, and manage personalized friend invites with notes, previews, revocation, and a deduplicated friends roster across **22 Typed RPC procedures**.
- **Dual-Mode UI (`Humans | Agents`):** Human Mode renders an **Espresso Velvet & Gold** consumer neobank (desktop + native mobile bottom tab bar) with zero technical jargon; flipping to **Agents** reveals `/rpc/schema.json`, `/rpc/client.js`, `/llms.txt`, Agent API token management, cURL probes, and the Formal Proof Inspector.

---

## Local Development & Verification

Requires the Bitmunk toolchain (`bitmunk`, `acorn`, `bitmunk-core`, `bmdock`) with `BITMUNK_HOME` set.

```bash
# 1. Verify dependency Merkle hashes and capability ceilings
acorn verify . --json

# 2. Run all inline unit, auth, invite, and mocked AI tests
acorn test . --json

# 3. Generate and independently verify zero-hole @verified proof certificate
bitmunk report . --no-cache --emit-cert target/audit.bmcert --json
bitmunk-core check target/audit.bmcert --json

# 4. Build static FROM scratch OCI image (~4 MB)
bitmunk build . --release --static --docker -t acornpay:local --load --port 8080/tcp

# 5. Run locally in deterministic sandbox mode (no GEMINI_API_KEY required)
docker run --rm -p 8080:8080 \
  -e PORT=8080 -e HOST=0.0.0.0 \
  -e ACORNPAY_AI_MODE=sandbox -e BITMUNK_AI_PROFILE=local \
  -e ACORNPAY_VAULT_SECRET="LOCAL-DEMO-CANARY" \
  acornpay:local

# 6. Run the 9-vector automated red-team attack suite (50-thread TOCTOU, Sybil, prompt injection, XSS, auth/API keys/invites)
python3 redteam/attack_suite.py --url http://127.0.0.1:8080 --vault-canary "LOCAL-DEMO-CANARY"
```

---

## Hosting Plan (Isolated GCP Cloud Run + Firestore)

To keep the public \$5,000 bounty strictly blast-radius-isolated from `bitmunk.ai`, AcornPay is designed to deploy into its **own dedicated GCP project** on **Google Cloud Run (`us-east1`)** backed by a named **Firestore Enterprise** database via `bm_odm`:

1. **Isolated GCP Project:** Create a dedicated project (e.g. `acornpay-vault`) with Cloud Run, Artifact Registry, Secret Manager, and Firestore Enterprise (`acornpay-db`).
2. **Firestore Security Rules:** Deploy [`firestore.rules`](firestore.rules) (server-only deny-all for direct client SDKs; Cloud Run authenticates server-side via GCP ADC).
3. **Runtime Secrets (Cloud Run / Secret Manager):**
   - `ACORNPAY_VAULT_SECRET` — funded Base USDC wallet private key or claim secret (`Secret<Str>`).
   - `ACORNPAY_VAULT_ADDRESS` — public Base `0x...` address displayed on the Basescan link.
   - `ACORNPAY_SIGNING_KEY` — high-entropy HMAC session signing key (`Secret<Str>`).
   - `GEMINI_API_KEY` — live Gemini key for `decide<T>` + `answer<T>` (`ACORNPAY_AI_MODE=live`).
   - `FIRESTORE_PROJECT_ID` & `FIRESTORE_DATABASE_ID` — enables live `bm_odm` GCP Firestore REST transactions.
4. **Build & Push Container:**
   ```bash
   bitmunk build . --release --static --docker \
     -t us-east1-docker.pkg.dev/<PROJECT_ID>/acornpay/acornpay:latest --push --port 8080/tcp
   ```

---

## Updating for Upcoming Bitmunk Releases

When upgrading to a newer Bitmunk toolchain release, refresh the bundled store dependencies and lockfile:

```bash
acorn add bm_odm --allow-uses cache --allow-uses clock --allow-uses crypto --allow-uses env --allow-uses fs --allow-uses net --allow-uses rand --allow-uses secret.expose
acorn add bm_web_kit --allow-uses cache --allow-uses crypto --allow-uses fs --allow-uses secret.expose
acorn add bm_json
acorn add bm_base64
acorn verify . --json && acorn test . --json && bitmunk report . --no-cache --json
```
