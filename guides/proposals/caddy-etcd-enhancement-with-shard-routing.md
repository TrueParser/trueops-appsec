# Caddy etcd Enhancement with Shard Routing

**Status:** **LOCKED architecture and ownership contract**; implementation and acceptance remain pending; deployment sizes are configurable

**Architecture decisions locked:** 2026-12-23

**Repository audited:** `TrueParser/trueops-appsec`  
**Branch audited:** `main`  
**Original source audit HEAD (not re-audited for this revision):** `f2325571a0cc433274b7e37bf208ba146f67d7c5` (`feat(caddy): add durable dynamic upstream pools`)  
**Pinned upstream in audited repo:** Caddy `v2.11.9`, CertMagic `v0.25.6`  
**Companion proposal:** `wiresocket-trueops-sharding-proposal.md`

The Caddy distribution remains a standalone, reviewed binary. It does not import TrueOps application packages, call a routing microservice, or become a second WireSocket control plane.

The locked design uses one routing-prefix watch per active registry runtime,
one atomically published immutable routing snapshot, native request draining,
and last-known-good recovery backed by independent TrueOps authorization.
It requires no edge acknowledgement mechanism, additional coordination service
or mandatory certificate pre-issuance.

---

# 1. Functional Requirements and Goals

## 1.1 Frozen edge topology

The provider edge is a shared Caddy tier in front of N completely isolated WireSocket shards. Launch with one Caddy and one etcd member on one server, and one Controller plus standalone MySQL on the first separate shard server. Use independent Docker Compose bundles; see §4 for gateway backup/restore and the companion proposal for Controller packaging/recovery.

```text
Internet / Bunny DNS
         |
Global Caddy (one initially, scale to N)
         |
   private Controller endpoints
    |         |          |
Shard S1   Shard S2   Shard SN
MySQL S1   MySQL S2   MySQL SN

Shared etcd: routing + CertMagic storage
```

Each configured Caddy can independently route to the owning shard. Caddy instances are global edge nodes and do not have shard IDs. Caddy instance count and etcd voting membership are independent; adding a Caddy instance or shard does not require adding an etcd voter. Use one etcd member at launch and an operator-selected quorum topology later, keeping voting membership small and low-latency subject to measured write latency and availability requirements. Do not hardcode any node count in code, config schema or acceptance. Do not claim HA for the initial single-server edge. Additional Caddy instances reuse shared etcd storage and the same routing contract; Bunny DNS configuration reflects actual configured public endpoints.

Exactly one designated shard hosts provider Host and licensing authority. Ordinary shards are not Host/license servers. The edge consumes the protected Host binding and exact provider hostname/path contract (§3.20); it does not implement licensing or provider administration.

## 1.2 Frozen WireSocket hostname model

The canonical operational hostname remains:

```text
{organization}.{account}.app.wiresocket.com
```

The full FQDN is the Organization realm.

The Account is the shard placement unit, therefore Caddy's logical resolution is:

```text
exact host
  → Account
  → shard
  → live backend member(s)
```

The router must never reinterpret `organization` as the shard key.

## 1.3 Static route, dynamic routing table

Do not create one Caddy route per Account, Organization, or shard.

Caddy configuration defines **how** to route. etcd supplies **where** to route.

The HTTP configuration should contain one generic WireSocket edge handler chain. Adding any of these must require no Caddy restart and no config reload:

- new shard;
- shard member replacement;
- Account signup;
- additional Organization;
- verified custom domain;
- authorized registry changes (automatic Account migration is deferred).

The custom module watches etcd and atomically updates its RAM snapshot.

Registry routing is configuration-based opt-in in the same distribution binary.
When the registry app and its route handlers are absent, ordinary Caddy routes
continue using their configured static backends or existing upstream pools;
there is no routing-registry client, watch or snapshot to initialize. Compiling
the module into the binary does not activate it, and no separate CLI flag or
router-specific binary is required. Independently configured etcd certificate
storage remains a separate configuration choice.

Explicit ordinary routes may coexist with registry routes. A request assigned
to a registry route must never fall through to an ordinary/default backend
because its tenant is unknown, the initial snapshot is unavailable or the
owning shard has no eligible member. Registry failure never changes routing mode.

## 1.4 No standalone router process

The shard router is an in-process **Caddy module compiled into `trueops-appsec`**.

Do not add:

- a separate Go router executable;
- a sidecar;
- an internal HTTP routing service;
- a second reverse-proxy hop;
- a WireSocket API call on every request.

Use Caddy's native handler/reverse-proxy extension points.

## 1.5 Shared TLS state

All configured provider Caddy instances, including the single-instance launch deployment, use the same CertMagic storage through etcd.

The storage must cover:

- certificate/key material;
- ACME account/state;
- OCSP/related CertMagic objects;
- distributed certificate issuance/renewal locks;
- all other state expected by the exact pinned CertMagic storage interface.

There is no separate "certificate registry" application. etcd-backed `certmagic.Storage` is the certificate state owner.

## 1.6 Bunny DNS-01

Compile the existing `caddy-dns/bunny` provider into the custom binary as:

```text
dns.providers.bunny
```

Use it for ACME DNS-01 on provider-controlled WireSocket DNS zones.

The Bunny API credential is a protected runtime secret, not a Caddyfile literal committed to source control.

For customer-owned custom domains, a CNAME from the application hostname to WireSocket does not transfer DNS challenge authority. Custom-domain issuance must therefore use either:

- normal HTTP-01/TLS-ALPN through the global edge; or
- explicit `_acme-challenge` delegation into a provider-controlled Bunny DNS zone if DNS-01 is required.

Do not assume ordinary CNAME routing grants Bunny permission over the customer's DNS zone.

## 1.7 Dynamic certificate eligibility

Use Caddy's On-Demand TLS permission extension point for dynamic exact hosts.

The permission decision must use the same in-memory registry snapshot as the router.

Only an exact active tenant host from the registry or explicitly configured reserved provider hostname is eligible for new on-demand issuance. This keeps the existing WireSocket invariant:

> wildcard DNS does not authorize arbitrary certificate issuance.

Do not use an HTTP `ask` callback to a WireSocket shard when the registry is already in Caddy RAM.

## 1.8 etcd consistency contract

Authoritative etcd KV operations are strictly serializable/linearizable. Watches are ordered, atomic by revision, reliable within retained history, and resumable, but are not linearizable.

Therefore the Caddy design is:

```text
startup:
  linearizable snapshot at R
  + watch from R+1

request:
  RAM-only lookup

control-plane correctness:
  etcd revision/CAS
```

Do not issue etcd `Get` on each HTTP request.

The first request after a registry commit may reach a Caddy whose watcher has not yet applied that revision. That is an accepted consequence of a RAM hot path. Activation/retirement and drain semantics must make this safe; automatic Account migration is deferred. If per-request global linearizability were required, it would require a distributed read on the hot path and is explicitly not this design.

Registration does not wait for acknowledgements from Caddy instances. The owning
shard reserves Account placement and commits application registration, then
publishes related active Account and exact-host records atomically through a
native etcd transaction with the required ownership/CAS checks. Reuse TrueOps'
existing operation recovery mechanism to reconcile MySQL/etcd failures and
uncertain publication; do not assume a transaction spans both systems or add a
new coordinator. Caddy only consumes these records.

Each active registry runtime applies the native watch independently. Brief
propagation delay is accepted: a not-yet-visible host is rejected and an
unresolved placement/signup route is unavailable, without a foreground etcd
lookup or shard guess. There is no fixed watch-delivery deadline. Application
clients may retry according to the existing operation semantics; Caddy must not
replay uncertain registration side effects.

## 1.9 Preserve original Host and native authorization boundary

Caddy must forward the original request Host unchanged to the selected WireSocket backend.

Caddy must not inject or trust a public tenant header as authorization.

WireSocket remains responsible for:

```text
Host → local customer_domains
authenticated identity
OrganizationScope
permissions
resource ownership
```

The edge decides only the backend.

Before publishing tenant suspension, termination or domain retirement to etcd,
TrueOps must enforce the new lifecycle/ownership state on every backend member
that can still serve the affected hostname, including draining members. A stale
Caddy snapshot must not let that backend authorize a disallowed operation.
Never reassign a hostname to another tenant while a previous backend can still
serve it under its former ownership. Caddy remains a router, not the tenant
authorization authority; no Caddy acknowledgement protocol is required.

## 1.10 No request-path distributed storage

Normal HTTP requests and TLS handshakes after certificate load must not query etcd for routing.

The runtime state must be preloaded/cached:

- route registry in the custom module's RAM;
- certificates in Caddy/CertMagic's normal in-process certificate cache;
- etcd used for synchronization/persistence/watch, not every request.

Use ordinary immutable Go data structures in RAM; an OS memory-mapped file is
not required. TLS permission checks use the RAM registry. Retain native Caddy
on-demand TLS: certificate cache misses, issuance and renewal may perform their
normal storage/ACME I/O. Pre-issuing every tenant certificate is not required.
The zero-etcd-lookup requirement concerns routing and registry permission
decisions, not eliminating certificate operations, proxy transport or AppSec I/O.

## 1.11 Failure behavior

- No valid initial routing snapshot: Caddy edge configuration does not become ready.
- Unknown host: reject; do not guess an Account.
- Known host but missing Account placement: reject/503.
- Known Account but no live shard member: 503; never fail over to another shard.
- Temporary watch failure after a valid snapshot: continue last-known-good routes while surfacing degraded registry freshness.
- Compacted watch revision: resnapshot linearly and resume.
- Invalid registry revision after a valid snapshot: retain the last valid
  published snapshot, report degradation and recover after authoritative data
  is corrected; never partially publish invalid state or claim freshness.
- Persistent unchanged invalid state: await corrective changes or use bounded,
  backoff-controlled recovery attempts; never endlessly resnapshot the same data.
- Cert storage unavailable during issuance/renewal: fail according to CertMagic/Caddy semantics; never issue independently with local-only storage.
- Registry data must never be silently regenerated from DNS.

---

# 2. Registry and Integration Contract Consumed by Caddy

## 2.1 etcd namespaces

Routing:

```text
/wiresocket/edge/v1/
```

Shared Caddy storage:

```text
/wiresocket/caddy-storage/v1/
```

The two namespaces must remain isolated. Caddy's generic storage `Delete/List` implementation must never operate on the routing prefix.

## 2.2 Persistent routing keys

```text
/wiresocket/edge/v1/shards/{shardID}/config
/wiresocket/edge/v1/shards/{shardID}/allocated
/wiresocket/edge/v1/accounts/{accountSlug}
/wiresocket/edge/v1/hosts/{fqdn}
/wiresocket/edge/v1/system/host-shard
```

Caddy only needs `allocated/limit` for the special public pre-Account signup routing path. Ordinary Account traffic uses Account placement.

Example:

```json
/shards/s1/config
{
  "limit": 100,
  "enabled": true
}

/accounts/acme
{
  "account_ref": "opaque-account-reference",
  "shard_id": "s1",
  "state": "active"
}

/hosts/org1.acme.app.wiresocket.com
{
  "account": "acme",
  "kind": "organization",
  "subject_ref": "opaque-org-reference",
  "state": "active"
}

/hosts/operations.customer.example
{
  "account": "acme",
  "kind": "custom",
  "subject_ref": "opaque-org-reference",
  "state": "active"
}
```

The `/system/host-shard` record binds the unique provider Host/licensing authority to a stable shard ID. It is provisioned by authorized deployment/Host authority only; Caddy consumes it read-only. Reserved exact provider hostname/path settings are shared with the Controller deployment contract; these are not tenant Account records. Do not permit a tenant/custom-host record to shadow a reserved name.

## 2.3 Lease-backed shard members

```text
/wiresocket/edge/v1/shards/{shardID}/members/{nodeID}
```

Example:

```json
{
  "address": "192.168.1.11:8080",
  "provider_authority": false
}
```

These are WireSocket private backend addresses, not public domain names. The optional `provider_authority` boolean defaults to false; only an explicitly Host/licensing-enabled ready member of the designated shard may advertise true. Normal tenant traffic can use all ready members; provider Host/licensing paths use only authority-enabled members. Launch with one authority process; do not infer authority from membership alone.

Member keys must disappear with their etcd leases when a WireSocket process stops renewing.

Only application-ready shard members may register as eligible backends. A
running process or live lease alone is not proof of application readiness.
TrueOps owns readiness publication/withdrawal and independent authorization;
Caddy consumes membership without becoming a readiness coordinator.

## 2.4 Required temporary signup route

The fixed public signup surface exists before an Account placement is available.

The companion TrueOps proposal's route-ID design is required for hosted sharding:

```text
/wiresocket/edge/v1/signup-routes/{routeID} → shardID
```

This state is TTL-bound and used only to return the verification flow to the shard that owns its local pending signup record.

It is routing metadata, not authentication.

The owning shard must independently reject unknown or expired route IDs,
including requests forwarded by an edge retaining an older snapshot. A stale
edge must never cause a follow-up to be assigned to a different shard.

## 2.5 Caddy RAM projection

Build an immutable logical snapshot:

```text
hosts:
  fqdn → {account, kind, subject}

accounts:
  account → {shard, state}

shards:
  shard → {config, live members}

signupRoutes:
  routeID → shard

system:
  designated Host shard ID
```

Maintain one currently published immutable snapshot per active registry runtime.
Publish a replacement atomically only after a complete etcd revision has been
applied and the resulting state validated. Requests already admitted may retain
older immutable snapshot/backend generations until their downstream work ends;
one published snapshot does not mean only one generation may exist in memory.

Do not mutate maps being read by requests. Prefer immutable state plus `atomic.Pointer`/equivalent read path over a mutex around every request.

Parse and validate registry inputs during update processing. Start with the
simplest correct snapshot representation; optimize copying, sharing and memory
retention only after benchmarks show a need. Do not introduce another cache or
custom memory-management framework in advance.

## 2.6 Startup/watch algorithm

Required sequence:

```text
1. establish authenticated etcd client
2. linearizable Range over routing prefix
3. capture returned revision R
4. construct and validate complete snapshot
5. establish Watch from R+1
6. atomically publish snapshot
7. apply complete watch revisions in order
```

Use one routing-prefix watch per active registry runtime, shared by that
runtime's routing and TLS-permission consumers. Do not create one watcher per
tenant, host or handler. Native graceful reload may temporarily overlap old and
new runtimes; each must release its owned watcher/client according to Caddy's
lifecycle without prematurely releasing state used by admitted requests.
Independent certificate-storage/lock watches are outside this routing-watch
count. No custom process-global watcher or new coordination protocol is required.

On watch disconnect:

```text
resume from last applied revision + 1
```

On compaction:

```text
take a new linearizable snapshot
restart watch
```

Do not start from an unversioned "current" watch after a snapshot; that can lose updates between snapshot and watch establishment.

An invalid revision never advances the published snapshot's revision. Keep
observed/recovery progress distinct from the last validated published revision;
watch connectivity alone does not establish freshness. Reconnect/recovery must
retain or reconstruct all state needed for a complete valid candidate, rather
than skipping invalid events and declaring later state current. Apply the
persistent-invalid-data policy in §3.22.

## 2.7 Canonical hostname resolution

For:

```text
org.acme.app.wiresocket.com
```

the Account component is `acme`.

However, parsing the Account label is not sufficient to authorize the hostname. The router must first require that the **complete hostname** exists in the exact hosts registry.

Resolution:

```text
exact host registry
   ↓
Account = acme
   ↓
accounts/acme = shard s1
   ↓
live members of s1
```

This allows:

```text
org1.acme.app.wiresocket.com
org2.acme.app.wiresocket.com
```

to share Account placement while remaining distinct exact Organization realms.

## 2.8 Custom hostname resolution

A hostname outside `app.wiresocket.com` is never parsed for Account labels.

It must exist exactly in the host registry.

```text
operations.customer.example
  ↓ exact lookup
Account acme
  ↓
Shard s1
```

## 2.9 Backend generation semantics

A request should acquire one immutable backend generation before invoking native reverse proxy logic.

If registry state changes while that request is executing:

- the admitted request retains its generation;
- retries for that request use its admitted generation unless Caddy's native proxy semantics require otherwise;
- new requests use the newest published snapshot;
- old state is released only after no request references it.

This is the same lifecycle principle already proven by the repository's `modules/upstreampool` implementation.

Do not turn `trueops_pool` itself into the global shard registry. It is configured around named pools and Admin updates; the shard router is a different lookup problem. Reuse the lifecycle pattern, not the current control API.

## 2.10 TLS eligibility

The On-Demand TLS permission module should answer:

```text
hostname exists in active exact-host snapshot or configured reserved provider names?
```

No network call.

This must use identical rules on all configured Caddy instances; a short revision-propagation delay remains possible. Do not claim simultaneous activation across watchers.

The router and TLS permission must use the same host normalization rules so a name cannot be denied for routing but accepted for issuance, or vice versa.

---

# 3. Required Changes in `trueops-appsec`

## 3.1 Preserve the current distribution model

The audited repository is already structured correctly:

```text
cmd/caddy/main.go
modules/appsec/
modules/upstreampool/
tests/
.github/workflows/release.yml
```

`cmd/caddy/main.go` is a thin Caddy launcher with explicit module imports. Preserve this.

Do not:

- fork or patch upstream Caddy;
- add xcaddy/runtime compilation on deployment hosts;
- add a generic plugin installer;
- import `TrueParser/TrueOps`;
- add a configuration database;
- add a new management daemon.

## 3.2 Add reviewed direct dependencies

Add and pin:

```text
go.etcd.io/etcd/client/v3
github.com/caddy-dns/bunny
```

Do not use floating branches or `@latest`.

The Bunny repository exposes the Caddy module:

```text
dns.providers.bunny
```

and uses the supported libdns provider model.

Before committing the dependency, record/review the exact Bunny source commit used with the existing Caddy `v2.11.9` dependency graph. The Bunny project does not need to dictate the Caddy version in this repository; Go module resolution must retain the audited WireSocket Caddy pin unless a separate compatibility review authorizes an upgrade.

## 3.3 Extend `cmd/caddy/main.go`

Keep explicit imports and add:

```go
_ "github.com/TrueParser/trueops-appsec/modules/etcdstorage"
_ "github.com/TrueParser/trueops-appsec/modules/shardrouter"
_ "github.com/caddy-dns/bunny"
```

The exact package paths/module IDs are implementation details, but the binary must contain the reviewed modules explicitly.

Release acceptance must assert their presence through:

```text
caddy list-modules
```

## 3.4 Add `modules/etcdstorage`

Implement a Caddy storage module backed by the official etcd v3 client.

Recommended module ID:

```text
caddy.storage.wiresocket_etcd
```

Use a WireSocket-specific module name to avoid collision with unrelated third-party etcd storage implementations.

### Interface

The exact pinned CertMagic `v0.25.6` `Storage` contract requires:

```text
Locker
  Lock
  Unlock

Storage
  Store
  Load
  Delete
  Exists
  List
  Stat
```

The optional lease-renewal interface may be implemented where it improves long-running distributed lock behavior.

### Storage namespace

All storage keys are rooted beneath:

```text
/wiresocket/caddy-storage/v1/
```

Map CertMagic path-like keys beneath that prefix without allowing `..`, absolute-path, or prefix escape.

### Store/Load

Use etcd KV directly.

Required semantics:

- completed `Store` is visible to subsequent linearizable `Load`;
- overwriting a key replaces the complete value;
- values are byte-preserving;
- missing `Load`, `List`, and `Stat` return the expected not-found semantics;
- cancellation propagates;
- no partial object writes.

If `Stat` requires modification time that etcd does not expose as wall-clock metadata, store a small versioned envelope containing the payload metadata needed by the CertMagic contract. Do not invent filesystem semantics beyond what Caddy requires.

### Delete

CertMagic supports deleting both individual file keys and directory-like prefixes.

Implement prefix-bounded deletes strictly inside the Caddy-storage namespace.

Do not let a malformed key delete:

```text
/wiresocket/edge/v1/
```

or any unrelated etcd prefix.

### List

Implement Caddy's path-component semantics, including recursive/non-recursive behavior, against the namespaced prefix.

Test the exact CertMagic expectations rather than assuming plain etcd prefix listing is sufficient.

## 3.5 Distributed CertMagic locks

Certificate issuance and renewal coordination must use a real distributed etcd lock.

Use etcd lease/session/concurrency primitives or equivalent CAS+lease implementation with:

- unique lock ownership;
- lease keepalive while held;
- blocking acquisition honoring context cancellation;
- unlock only by the owning lock handle;
- clean lease/session cleanup;
- no process-local-only mutex pretending to be cluster coordination.

Where practical, preserve fencing/ownership evidence consistent with CertMagic's locking guidance.

Lock keys belong under a dedicated Caddy-storage lock prefix.

Concurrent Caddy processes must never independently obtain the same hostname certificate merely because local disk locks differ.

## 3.6 etcd storage security

Configuration must support:

```text
endpoints
CA file
client certificate file
client key file
dial timeout
storage prefix
```

Production must use TLS/mTLS.

Do not log:

- client key contents;
- certificate private keys stored by CertMagic;
- Bunny API keys;
- etcd credentials.

Provisioning should reject invalid/insecure production configuration rather than silently falling back to local file storage.

## 3.7 Add `modules/shardrouter`

Implement the routing module as a Caddy application plus native HTTP/reverse-proxy extension points.

Recommended logical components:

```text
wiresocket_registry app
    owns etcd client + watcher + immutable snapshot

http.handlers.wiresocket_route
    resolves exact host/account/shard for one request

http.reverse_proxy.upstreams.wiresocket_shard
    returns live backend members from the request's admitted snapshot

tls.permission.wiresocket_registry
    authorizes on-demand TLS from exact host registry
```

The exact public module IDs should be frozen during implementation review.

Do not add an additional listener or router process.

These modules activate only through explicit Caddy configuration. Ordinary
routes retain native behavior when they are absent; a handler referencing a
missing registry app is a configuration error, not permission to use a fallback.

## 3.8 Router provisioning

At provision/start:

1. validate provider base domain, expected `app.wiresocket.com`;
2. connect to etcd using TLS/mTLS;
3. take the linearizable routing snapshot;
4. validate key/value schema and duplicate/conflicting state;
5. start the revision-correct watch;
6. only then mark the registry app usable by request handlers.

Malformed authoritative registry state is an operational error. Do not silently route around it.
Without a valid initial snapshot, the configured registry route stays unready.
After startup, follow §3.22 rather than discarding a last valid snapshot or
silently publishing an invalid replacement.

## 3.9 Router request path

The ordinary path must be bounded and memory-local:

```text
Normalize Host
   ↓
snapshot.hosts[host]
   ↓
snapshot.accounts[account]
   ↓
snapshot.shards[shard].members
   ↓
native reverse_proxy
```

No:

- etcd RPC;
- JSON decode;
- DNS query;
- SQL query;
- WireSocket HTTP call;
- Caddy config mutation.

Parse/validate registry JSON only when building a new snapshot.

## 3.10 Host normalization

Normalize according to DNS hostname semantics used by WireSocket:

- lowercase;
- remove one terminal dot;
- reject invalid host/port syntax;
- do not trust `X-Forwarded-Host` as the tenant selector.

If Caddy has already normalized the host safely, reuse the native request value rather than duplicating divergent parsing.

For ordinary tenant routing, the complete exact hostname must be present in the host registry. Reserved provider hostname/path handling is explicitly separate (§3.20).

## 3.11 Native reverse proxy integration

Do not implement proxy transport manually.

Use Caddy's existing `reverse_proxy` handler and return selected WireSocket backends through a dynamic upstream source.

This retains:

- Caddy transport behavior;
- retries/load balancing;
- HTTP/1.1, HTTP/2 and supported upgrades;
- connection pooling;
- observability;
- existing AppSec handler ordering.

The shard module selects candidate upstream addresses only.

## 3.12 Preserve Host

The upstream request must retain:

```text
Host: org.account.app.wiresocket.com
```

or the original verified custom hostname.

Do not replace it with:

```text
Host: 192.168.1.11:8080
```

WireSocket's existing `customer.Resolve()` depends on the original host.

Add explicit acceptance tests rather than assuming proxy defaults forever.

## 3.13 Backend selection and draining

Each snapshot shard contains the currently live member addresses from etcd leases.

For each admitted request:

- capture the immutable member generation;
- hand those addresses to native reverse proxy;
- do not hold registry locks while proxying.

When a member disappears or Account placement changes:

- new requests use the new snapshot;
- already admitted requests may finish against their old generation;
- no process restart/reload is needed.

The existing `upstreampool` code already proves the repository's preferred generation/drain pattern. Reuse/refactor only the smallest common primitive if actual implementation shows benefit; do not perform a speculative refactor first.

## 3.14 Do not overload `modules/upstreampool`

Keep `trueops_pool` for its existing reviewed purpose.

It currently provides:

- named configured pools;
- revisioned Admin `GET/PUT`;
- storage-backed checkpoints;
- drain-safe generations;
- dynamic `reverse_proxy` upstream source.

The new router instead provides:

- arbitrary Account lookup;
- exact hostname eligibility;
- shard membership watch;
- no per-Account Caddy config;
- no Admin PUT for normal route changes.

Do not represent thousands of Accounts as thousands of configured `trueops_pool` entries.

Because global Caddy storage becomes etcd-backed, existing pool checkpoints will automatically use the new configured Caddy storage. Preserve the existing requirement that each Caddy process has a unique `state_id` for its independently controlled pool namespace.

## 3.15 Add On-Demand TLS permission module

Implement `caddytls.OnDemandPermission` under the `tls.permission` namespace.

Decision:

```text
normalized SNI hostname
  ↓
exact active tenant host exists in current RAM snapshot or exact reserved provider name?
  yes → permit
  no  → deny
```

Do not perform an etcd read for this TLS permission decision. Native certificate
loading/issuance remains governed by Caddy/CertMagic, as specified in §1.10.

Do not permit:

```text
*.acme.app.wiresocket.com
```

merely because `acme` is an active Account.

The exact tenant host must already have been activated by WireSocket. Reserved provider names are explicit deployment configuration, not wildcard exceptions. A cached TLS certificate is never an authorization grant; retired hosts must still fail HTTP routing/realm authorization.

This module replaces the old pattern of appending every approved hostname to a Caddy route matcher.

## 3.16 Shared certificate behavior

Configure every provider edge instance with:

```text
storage = wiresocket_etcd
```

When one node obtains or renews a certificate:

- CertMagic distributed locking coordinates the operation;
- certificate/key material is stored in etcd;
- other nodes load the same object when needed;
- each node may retain its normal local in-memory certificate cache.

No certificate copy job between Caddy nodes.

No WireSocket shard stores public certificate private keys in MySQL.

## 3.17 Bunny DNS provider

Add the Bunny module and configure DNS-01 for provider-controlled names.

Example Caddyfile-level intent:

```caddyfile
{
    storage wiresocket_etcd {
        # etcd endpoints + protected TLS credential paths
    }

    acme_dns bunny {env.BUNNY_API_KEY}

    on_demand_tls {
        permission wiresocket_registry
    }
}
```

The exact syntax for custom modules must follow their implemented Caddyfile unmarshalling. JSON configuration is acceptable and may be preferable for the reviewed provider edge.

Do not place the API key in repository configuration examples except as an environment placeholder.

## 3.18 TLS policies

Use On-Demand TLS for dynamically registered exact dashboard names.

Provider-controlled names beneath `app.wiresocket.com` may use Bunny DNS-01.

For customer custom domains:

- prefer HTTP-01/TLS-ALPN through the same public edge where compatible; or
- require ACME challenge delegation if DNS-01 is selected.

Do not require WireSocket to mutate Caddy configuration for every custom domain.

## 3.19 Handler order with AppSec

Preserve the existing AppSec ownership boundary.

A conceptual request chain is:

```text
Caddy TLS
  ↓
HTTP routing
  ↓
existing edge/AppSec protections
  ↓
wiresocket_route
  ↓
native reverse_proxy using wiresocket_shard upstream source
  ↓
WireSocket shard
```

Do not bypass WAF/Bot policies merely because routing became dynamic.

The router does not inspect request bodies and should add no body buffering.

## 3.20 Public signup and reserved provider routes

Use explicit exact reserved provider hostname configuration agreed with TrueOps. Reserve `admin.app.wiresocket.com`, the existing licensing hostname (verify from source/configuration, no invented hostname), and the configured public signup hostname. These names are eligible for TLS independently of Account records; reject tenant/custom-host collisions. Preserve original Host and existing independent authorization.

For the initial signup request, select an eligible live shard using the companion proposal's deterministic `allocated / limit` and stable shard-ID tie-break. Only exact allowlisted signup paths can enter this selection; subsequent requests must carry the registered route ID and remain on that shard. Unknown/expired route IDs fail safely rather than selecting another shard. A temporarily lagging watcher may return a retryable unavailable response; it must not reselect a shard for a follow-up. The Caddy module reads but never creates route IDs, Account placements or license state. If no eligible shard exists, return service unavailable. The final Account reservation remains Controller-owned.

Host administration and licensing requests route to the shard identified by `/system/host-shard`, using only its live `provider_authority=true` member addresses. If signup shares the admin hostname, path selection distinguishes signup from Host requests; otherwise Host/admin/license paths never use signup allocation. Missing binding or unavailable members return 503. Never fall back to another shard or trust a caller-supplied shard header. Verify that provider-specific routing and TLS policy cannot bypass existing AppSec controls or grant Organization authority.

## 3.21 Caddy configuration shape

The edge should remain one generic route. Conceptually:

```json
{
  "apps": {
    "trueops_registry": {
      "etcd": {
        "endpoints": ["https://..."]
      },
      "base_domain": "app.wiresocket.com"
    },
    "http": {
      "servers": {
        "edge": {
          "routes": [
            {
              "handle": [
                {"handler": "trueops_appsec", "...": "..."},
                {"handler": "wiresocket_route"},
                {
                  "handler": "reverse_proxy",
                  "dynamic_upstreams": {
                    "source": "wiresocket_shard"
                  }
                }
              ]
            }
          ]
        }
      }
    }
  }
}
```

This is illustrative, not a command to copy exact module IDs before implementation freezes them.

There is no generated route per Account.

## 3.22 Registry outage behavior

Maintain explicit state:

```text
ready
degraded
unready
```

- `unready`: no complete initial snapshot; do not route.
- `ready`: watch current and healthy.
- `degraded`: valid last-known-good snapshot exists but watch is disconnected/recovering.
- A connected watch with invalid/unvalidated authoritative changes also leaves
  the registry degraded; never report the retained snapshot as current.

Do not discard the last valid snapshot merely because one watch RPC disconnects.

Do not continue indefinitely without visibility. Expose bounded diagnostic status through the existing Caddy Admin listener/logging, not another public port.

For malformed authoritative updates:

- Validate the complete candidate revision before atomic publication; never
  publish only its valid records or apply a partial revision to reader maps.
- Retain the last valid snapshot and its actual revision while reporting
  degradation, the invalid observed revision and a bounded, secret-free reason.
- A fresh snapshot containing the same invalid data does not repair it. Avoid
  tight retry/resnapshot loops: await authoritative correction or retry with
  bounded backoff. Revalidate a complete candidate before recovery publication.
- Report `ready` only after validation and revision-correct recovery establish
  the new published state; reconnection alone does not clear degradation.
- If no valid snapshot exists, remain unready and never fall back to another
  shard or an ordinary configured backend for registry-scoped requests.

Last-known-good routing relies on TrueOps enforcing tenant lifecycle and domain
ownership independently on every member that can serve the old route (§1.9).
It does not authorize hostname reassignment while the previous backend can
still serve that hostname, or acceptance of expired signup routes (§2.4).

## 3.23 Monitoring

At minimum expose/log bounded edge state:

```text
published validated registry revision
observed/recovery revision, separately identified
watch connected/degraded
last successful registry validation and bounded invalid-state reason
number of active accounts
number of active exact hosts
number of shards
number of live backend members
last successful resnapshot
```

Never use Account/Organization names as high-cardinality metrics labels.

Do not log customer request bodies, Bunny credentials, etcd credentials, or certificate key data.

## 3.24 etcd permissions

Use different etcd identities for Caddy and WireSocket.

Caddy requires:

```text
READ:
  /wiresocket/edge/v1/**

READ/WRITE:
  /wiresocket/caddy-storage/v1/**
```

Caddy must not be able to allocate Accounts or change shard limits through the routing namespace.

WireSocket needs the routing writes defined by its proposal and must not have access to the Caddy private-key namespace. The protected `/system/host-shard` binding is read-only for Caddy and ordinary shards, writable only by authorized deployment/Host authority. Flat global Account/host keys require trusted CAS writers; prefix RBAC does not establish value-based shard isolation. Preserve the companion proposal trust boundary.

The edge-to-shard transport must use authorized private connectivity and verified TLS with explicit backend certificate identity while preserving original application Host. Reuse existing private transport/CA ownership; do not expose raw Controller endpoints publicly or disable verification. Resolve the existing transport contract in the source audit; do not introduce a new CA or private networking subsystem.

## 3.25 Tests

### Unit tests

`modules/etcdstorage`:

- Store/Load overwrite semantics;
- Exists;
- recursive/non-recursive List;
- Stat;
- prefix-bounded Delete;
- cancellation;
- concurrent Store;
- distributed Lock/Unlock ownership;
- lock cancellation/lease loss.

`modules/shardrouter`:

- absent registry configuration preserves static/pool routes without creating
  a routing client/watch; independently configured storage remains independent;
- registry-scoped failures never select an ordinary/default backend;
- exact canonical host mapping;
- multi-Organization under same Account;
- same Organization slug under different Accounts remains distinct by full FQDN;
- custom-domain exact mapping;
- unknown host rejection;
- Account disabled/missing;
- shard with zero members;
- multiple members;
- immutable snapshot swap;
- watcher revision ordering;
- compaction resnapshot;
- invalid complete revisions leave the published snapshot/revision unchanged
  and report degraded even while the watch is connected;
- persistent unchanged invalid data causes no tight resnapshot/retry loop;
- corrected authoritative data recovers through a complete valid publication;
- no valid initial snapshot leaves the registry unready;
- old snapshot generations remain alive through admitted request completion.

### Integration tests

Use an isolated etcd fixture/test cluster where practical. Tests requiring maintainer external infrastructure remain explicitly gated according to existing repository rules.

Prove:

- Caddy starts from a linearizable snapshot;
- update reaches router without `/load` or process restart;
- Account/host publication uses one native etcd transaction and requires no
  Caddy acknowledgement; delayed propagation never triggers a request-path Get;
- new shard member appears/disappears by lease;
- only application-ready members are advertised;
- authorized registry change affects new requests; automatic Account migration is not an acceptance prerequisite;
- held request survives route update;
- original Host is preserved;
- multiple Caddy instances share CertMagic storage in a separately exercised multi-instance test; single-instance production launch also passes;
- one lock prevents duplicate concurrent certificate operation;
- storage survives Caddy process restart;
- graceful reload permits runtime overlap and cleans up each routing watcher
  without disrupting admitted work or certificate-storage watches;
- TrueOps recovery reconciles failed/uncertain MySQL-to-etcd registration using
  its existing operation owner, without duplicate placement or cross-shard retry;
- suspension/termination is enforced on all serving/draining backend members
  before registry publication, and hostname reassignment cannot expose old ownership;
- the owning shard rejects expired signup routes despite stale edge snapshots.

### Bunny acceptance

Real Bunny DNS mutation requires explicit local/authorized credentials and must not run by default in CI.

Prove against a controlled test zone:

- TXT challenge create;
- cleanup;
- successful DNS-01 certificate issuance;
- no credential leakage in logs.

### TLS permission acceptance

Prove:

```text
registered exact host → issuance allowed
unknown sibling host  → issuance denied
retired host          → new on-demand issuance denied
custom verified host  → allowed according to selected challenge policy
```

## 3.26 Performance acceptance

The router hot path must add only RAM map lookups and native upstream selection.

Benchmark against:

1. stock/native static reverse proxy;
2. current `trueops_pool` path;
3. new `wiresocket_route` path.

Measure:

- allocations/request;
- allocated bytes/request;
- p50/p95/p99;
- throughput;
- contention under concurrent requests;
- registry update/publication latency, allocation rate and retained memory
  across representative tenant counts and update bursts, including old snapshots
  held by active requests and recovery after they complete.

There must be **zero etcd network operations per ordinary routed request**.

Do not add caches on top of the already in-memory snapshot unless measurement proves a need.
No mmap representation, structural-sharing framework or other memory optimization
is required before these measurements establish its benefit.

## 3.27 Release pipeline

Update `.github/workflows/release.yml` so the exact release binary is verified to contain at least:

```text
http.handlers.trueops_appsec
trueops_pools / existing pool modules
dns.providers.bunny
caddy.storage.wiresocket_etcd
WireSocket registry/router module(s)
tls.permission WireSocket registry module
```

Keep:

- exact Go toolchain;
- exact dependency graph;
- Windows build/verification;
- native Linux amd64/arm64 execution;
- checksums/manifests/attestations;
- release reviewer gate.

Do not publish a build that has only cross-compiled successfully without the required native edge acceptance.

## 3.28 Expected source impact

Likely additions/changes:

```text
cmd/caddy/main.go

modules/etcdstorage/
  module.go
  storage.go
  lock.go
  storage_test.go
  lock_test.go

modules/shardrouter/
  app.go
  snapshot.go
  watch.go
  handler.go
  upstream.go
  permission.go
  *_test.go

go.mod
go.sum
README.md
guides/product-invariants.md
guides/performance-requirement.md
.github/workflows/release.yml
tests/...
```

Keep each file cohesive and within the repository's existing line-count limit.

## 3.29 Caddy edge acceptance checklist

The Caddy binary is not complete until all are true:

- [ ] registry activation is configuration-based opt-in; ordinary static/pool
  routes work without a routing watcher, and registry failures never fall back.
- [ ] `dns.providers.bunny` is compiled and pinned.
- [ ] etcd CertMagic storage implements the exact pinned storage contract.
- [ ] all configured Caddy instances use one shared certificate store; test single-instance and multi-instance operation without fixed node-count requirements.
- [ ] distributed lock prevents duplicate issuance work.
- [ ] etcd transport uses TLS/mTLS.
- [ ] router takes revision-correct snapshot + watch.
- [ ] watch reconnect resumes from the last revision.
- [ ] compaction triggers safe resnapshot.
- [ ] each active registry runtime owns one routing-prefix watch; graceful
  reload overlap and independent certificate watches are supported.
- [ ] one immutable snapshot is atomically published; admitted requests retain
  older generations until completion.
- [ ] invalid revisions never partially publish or claim freshness; persistent
  unchanged invalid data causes no tight resnapshot loop and correction recovers safely.
- [ ] registration publishes active Account/host bindings atomically with no
  Caddy acknowledgements and uses existing TrueOps operation recovery.
- [ ] backend lifecycle/domain enforcement remains authoritative during stale
  routing; reassignment waits until old backends cannot serve the hostname.
- [ ] ordinary request performs no etcd RPC.
- [ ] complete `org.account.app.wiresocket.com` must be registered.
- [ ] Account placement selects the shard.
- [ ] live member registry selects dynamic backend IPs.
- [ ] original Host reaches WireSocket unchanged.
- [ ] adding shard requires no Caddy reload/restart.
- [ ] adding Account requires no Caddy reload/restart.
- [ ] adding Organization requires no Caddy reload/restart.
- [ ] custom host activation requires no Caddy reload/restart.
- [ ] unknown host cannot trigger certificate issuance.
- [ ] existing AppSec behavior remains intact.
- [ ] route change allows existing admitted requests to drain.
- [ ] shard with no live members returns 503 instead of cross-shard failover.
- [ ] exact accepted binaries pass native amd64 and arm64 acceptance.

Additional acceptance:

- Initial single-instance Caddy/etcd Compose deployment succeeds; scale to additional Caddy instances without code changes or coupling to etcd member count. Measure etcd write latency independently of Caddy traffic.
- Reserved Host/licensing names resolve only to the designated shard; initial signup and follow-up route IDs work, unknown IDs fail, reserved-name collisions fail and certificates can be issued for configured provider names.
- No direct public backend access; backend transport verifies identity while preserving original Host.
- Gateway backup/restore (§4) proves certificate key continuity, registry consistency and revision-correct Caddy restart after etcd recovery.

---

## Audited implementation facts that drive this proposal

The current `trueops-appsec` repository already provides the correct foundation:

- `cmd/caddy/main.go` is a thin explicit-module launcher.
- `modules/appsec` integrates security directly into Caddy's request pipeline.
- `modules/upstreampool` already supports dynamic upstream replacement without HTTP configuration reloads, storage-backed revisions, and drain-safe request generations.
- `modules/upstreampool/state.go` already consumes Caddy's configured `certmagic.Storage`, so moving Caddy's global storage to etcd also gives existing pool checkpoints shared durable storage where configured.
- the release pipeline already validates the exact candidate binary on native Linux amd64/arm64 and records provenance.
- repository invariants explicitly forbid forking Caddy, adding a management database, adding a router hop, or importing TrueOps application ownership into this standalone distribution.

Current upstream contracts also support the design:

- Caddy has a `tls.permission` extension point for On-Demand TLS authorization.
- `caddy-dns/bunny` exposes `dns.providers.bunny` for Bunny DNS ACME challenges.
- CertMagic's pinned Storage contract explicitly requires cluster-safe storage plus distributed locking.
- etcd KV/Txn operations provide strict serializability while watches provide ordered/resumable revision streams rather than linearizable delivery.

These capabilities should be composed; no additional routing service is required.


# 4. Gateway production packaging and full backup/restore

## 4.1 Docker Compose distribution

Ship one versioned edge Compose bundle for the launch profile: custom Caddy (embedded official etcd client and reviewed routing/storage modules), separate etcd server container with persistent data volume, and backup tooling/container. Use pinned image versions, protected runtime secrets, private etcd client/peer endpoints, TLS/mTLS, restricted Admin access, explicit persistent volumes and restart/readiness configuration. Only Caddy's intended public HTTP/HTTPS ports are exposed. Do not embed the etcd server into the Caddy process. Preserve ordinary custom Caddy functionality when the global edge modules are not configured.

Support operator-selected Caddy instance count and etcd endpoints. A later multi-server topology reuses the same modules and configuration contracts; membership changes use native etcd tooling. No automatic provisioning, Kubernetes requirement, hardcoded node count or new management daemon. A single-member etcd deployment has no quorum redundancy. Additional Caddy instances alone do not make etcd highly available.

## 4.2 Full gateway backup to external S3

Use native etcd snapshot tooling to obtain a consistent snapshot, then store it and the complete gateway recovery manifest in an encrypted Restic repository on external S3-compatible storage. Back up routing registry, Host binding, CertMagic certificate/private-key/ACME state, and existing storage-backed checkpoints through the etcd snapshot. Also include Caddy configuration, etcd configuration/identity and required TLS/peer credentials, Bunny credential references or protected recoverable material, durable local files not in etcd, exact image/config versions and bootstrap instructions. External DNS/S3/account credentials must have an independently recoverable custody path; avoid plaintext secrets in logs or manifests. Do not copy a live etcd data directory as a substitute for native snapshots.

Expose backup/create, list, verify and restore through the edge deployment CLI/scripts using native etcd and Restic commands. Reuse existing tooling; do not create an HTTP backup service. Schedule, retention, repository and credentials are operator configured. Verify snapshot validity and command success before publishing backup success. Keep gateway and each shard backup repositories independently scoped.

## 4.3 Restore

Restore to a clean compatible deployment with old members/writers fenced. Recover the etcd snapshot using supported native restore tooling and the desired operator-selected membership configuration. Restore protected deployment configuration and secrets, then recover and verify registry ownership against shard MySQL using the companion proposal §4.3. Do not restore stale runtime leases as proof of live backend readiness; require current Controller registrations. Invalidate old Caddy watch state after restore and require a new linearizable snapshot before routing, using the native etcd revision-recovery procedure appropriate to the pinned version. Keep allocation and affected routes blocked until recovery validation completes. Do not assume separately timed backups are transactionally consistent or silently reroute Accounts.

Verify central Host binding, route eligibility, current members, certificate/key/ACME continuity and public/private TLS. Reopen traffic only when safe. Prove full gateway loss and fresh-server restore, plus affected shard recovery, without a new distributed service or global SQL database. Record recovery time and recovery point; this is disaster recovery, not automatic failover.
