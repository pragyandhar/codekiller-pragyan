# Conditional Stack Lens: GraphQL, gRPC, WebSockets, Webhooks & WebRTC

**Trigger**: Activated by `recon-mapper` when GraphQL (`apollo`, `graphql-yoga`, `strawberry`, `graphene`), gRPC (`.proto`, `grpc`), WebSockets (`ws`, `socket.io`, `gorilla/websocket`), Webhooks, or WebRTC (`RTCPeerConnection`, TURN/STUN) appear in the repo.  
**Standards Grounding**: ASVS 5.0 `V4.3`, `V4.4`, `V17` · OWASP GraphQL / gRPC / WebSocket / Webhook CheatSheets · WSTG `APIT-08`–`10`, `CLNT-09`

---

## 1. GraphQL (`V4.3`, `APIT-08`, `API3`, `API4`)

- **Field-Level & Nested Resolver AuthZ (CRITICAL)**: Checking AuthZ only at the root query/mutation misses nested graph traversal (e.g., `order { customer { privateNotes } }`). Verify authorization inside resolvers or the data-access layer for every sensitive type/edge.
- **Resource Exhaustion / DoS (`API4`)**:
  - Flag missing **query depth limits** (recursive `user { friends { friends { ... } } }`), **query complexity/cost limits**, **alias batching limits** (`a1: login(...), a2: login(...)` bypassing HTTP rate limits!), and **array batching** caps (`[{query:...}, ...]`).
  - Disable **introspection** (`introspection: false`) and **field suggestions** in production unless the schema is intentionally public (`V4.3.2`).
- **Input & Error Hygiene**: Enforce strict custom scalars/limits, disable stack traces/debug extensions in production responses, and ensure `GET` requests cannot execute mutations (CSRF defense).

---

## 2. gRPC (`gRPC Security Cheat Sheet`, Semgrep `go/grpc`, `javascript/grpc`)

- **Transport & mTLS**: Flag insecure plaintext channels (`grpc.WithInsecure()`, `grpc.credentials.createInsecure()`, `insecure_channel()`). Enforce TLS 1.2/1.3 and **mTLS** for internal service-to-service RPCs.
- **AuthN & Per-Method AuthZ Interceptors**: Verify unary AND streaming interceptors authenticate every RPC method (deny-by-default; watch for streaming RPCs bypassing unary auth interceptors!). Validate metadata tokens (`authorization`) on every call, never trust client-supplied `x-user-id` metadata.
- **Protobuf Validation & Size Limits**: Validate every field (lengths, enums, ranges, required fields — protobuf v3 defaults missing fields to `0`/`""`/`false`!) and set explicit `max_receive_message_length` / `max_send_message_length` and per-RPC deadlines/timeouts.

---

## 3. WebSockets & Server-Sent Events (`V4.4`, `WSTG-CLNT-09/20`)

- **Transport (`V4.4.1`)**: Require `wss://` (TLS); flag `ws://` in production configs.
- **Cross-Site WebSocket Hijacking (CSWSH — HIGH)**: Browsers do **NOT** enforce SOP on WebSocket upgrades and automatically attach cookies! If WS authentication relies on cookies, the server MUST strictly validate the `Origin` header against an exact allowlist during the HTTP upgrade handshake (e.g., flag Gorilla `CheckOrigin: func(r *http.Request) bool { return true }` or Socket.IO `cors: { origin: "*" }`).
- **Per-Message AuthZ & Re-Validation**: Never assume initial handshake AuthN covers all subsequent channel subscriptions (`join_room`, `subscribe(tenantId)`) or long-lived sessions after logout/revocation. Re-check object/tenant AuthZ on every subscription/action and enforce max message frame sizes & per-connection rate limits.
- **SSE (`WSTG-CLNT-20`)**: Verify AuthZ on stream endpoints, enforce `Content-Type: text/event-stream`, prevent CRLF event-stream injection (`\n\n` splitting events), and scope caches (`Cache-Control: no-store`).

---

## 4. Webhooks — Subscriber & Publisher (`Webhook Security Cheat Sheet`, `APIT-09`)

- **Subscriber (Inbound Webhooks)**:
  - Verify HMAC/asymmetric signature over the **exact raw request bytes** (before JSON parsing/re-serialization!) using constant-time compare (`timingSafeEqual` / `compare_digest`) **prior to** any business logic.
  - Enforce timestamp tolerance window (e.g., ±5 min) + deduplication store (`UNIQUE(event_id)`) to stop replays and duplicate deliveries.
  - Enforce `POST`-only, strict `Content-Type`, body size limit, and fail-closed on missing/invalid signature headers.
- **Publisher (Outbound Webhooks)**:
  - User-registered callback URLs are prime **SSRF (`CWE-918`)** vectors: enforce HTTPS-only, DNS resolution blocking private/loopback/link-local/metadata IPs with IP pinning (DNS rebinding defense), disabled redirects (`redirect: 'error'`), strict connect/read timeouts, bounded retries with backoff, and isolated egress network/proxy.

---

## 5. WebRTC (`ASVS 5.0 V17`)

- **TURN Server (`V17.1`)**: Authenticate TURN with short-lived ephemeral credentials (HMAC-based REST auth, not static credentials); block TURN relay access to private/loopback/cloud-metadata IP ranges (**TURN SSRF**!).
- **Media & Signaling (`V17.2`–`V17.3`)**: Enforce DTLS-SRTP media encryption (reject unencrypted SDES/RTP), authenticate signaling channels over WSS/HTTPS, verify room/peer membership before relaying SDP offers/ICE candidates, and prevent IP/ICE metadata leaks where privacy matters.
