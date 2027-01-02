# Brockhoff Cloud Fine-Grained Authorization AI-DLC Tooling

`authztools` lets people and AI agents define fine-grained authorization
**once**, prove it has no access holes, and generate the configuration for
each platform that enforces it.

Today, authorization is usually written straight into each platform's own
mechanism: Lake Formation grants, IAM policies, MCP-gateway tool rules,
relationship tuples. Nobody can read the policy as a whole, holes are found
in audits or incidents, and nothing checks what an agent generates. This
project replaces that with policy as code that is linted, formally
verified and translated. See [intent.md](intent.md) for the full problem
statement, goals and success criteria.

> **Status: early MVP.** The toolchain adapter and the Ory Keto translator
> work. The other components are planned; the spikes under
> [`spikes/`](spikes/) prove each one is feasible. See [Status](#status).

## How it works

```
policy (*.cedar, *.dw) ──► lint ──► verify (SymCC proofs, counterexamples)
                                        │
                                        ▼
                                    translate ──► AWS Lake Formation
                                        │     ├─► Amazon Bedrock AgentCore Policy
                                        │     ├─► Google Agent Gateway (IAM UAP)
                                        │     └─► Ory Keto (OPL + tuples)
                                        ▼
               equivalence check (target ⊆ policy) ──► access diff ──► apply ──► drift check
```

- **One source language: [Cedar](https://www.cedarpolicy.com/)**
  ([ADR-0001](docs/adr/0001-source-policy-language.md)). Agent rules that
  depend on history ("at most 3 refunds in 5 minutes") use the
  [Dogwood](docs/research/dogwood.md) temporal extension.
- **Formal verification first.** Invariants such as "a PII column is
  readable only with `pii_access`" are proved with
  SymCC (Cedar's verified symbolic compiler) and the cvc5 solver
  for *every* principal, resource and attribute value, not for sample
  requests. A failed proof comes with a concrete counterexample. When a
  proof is impossible, the tool falls back to exhaustive checking over a
  finite snapshot, then to tests, and says which level each property
  reached.
- **Honest translation.** Each target is less expressive than Cedar. A rule
  a target cannot enforce is never approximated: it is folded to the value
  that makes the target *stricter* (fail closed) and reported. Every
  translation is checked for soundness: the target grants nothing the
  source denies.
- **Same workflow for people and agents.** Every stage is a CLI command
  with machine-readable output and meaningful exit codes, so CI and AI
  agents can act on the results.

## Status

| Component | State | Where |
|---|---|---|
| Toolchain adapter: runs pinned `cedar`, `cvc5`, `dogwood`; typed, fail-closed results | **Working** | `src/authztools/toolchain/` |
| Ory Keto translator: OPL, tuples, `keto.yml`, depth safety, soundness proof | **Working** | `src/authztools/translate/keto/` |
| Keto live differential check and drift check against a real Keto | **Working** | `src/authztools/translate/keto/live.py` |
| Keto deployment safety checks and tuple apply | **Working** | `src/authztools/translate/keto/{safety,apply}.py` |
| Counterexamples: confirmed, minimised, replayable (`authztools explain`) | **Working** | `src/authztools/verify/{counterexample,evidence,values}.py` |
| Dogwood temporal-profile lint (`authztools lint dogwood`) | **Working** | `src/authztools/lint/dogwood/` |
| Proofs of temporal rate, budget and prerequisite properties (`authztools temporal prove`; also in `authztools report`) | **Working** | `src/authztools/verify/unbounded.py`, `bounded.py` |
| IR: rule conditions with leaf polarity and fail-closed folding; ReBAC userset rewrites and derived edges (`authztools lint rebac`) | **Working** | `src/authztools/ir/` |
| `verify`: invariants proved with SymCC, rule hygiene, evidence bundle | **Working** | `src/authztools/verify/` |
| Audit report: JSON (schema-valid, deterministic), Markdown, HTML, SARIF, compliance evidence status (`authztools report`) | **Working** (signing planned) | `src/authztools/report/` |
| Cedar source lint (`authztools lint cedar`; also run by `authztools report`) | **Working** | `src/authztools/lint/cedar/` |
| Access diff between two report bundles (`authztools diff`, G6) | **Working** | `src/authztools/report/diff.py` |
| AgentCore: rounding-safe number bounds (`authztools lint agentcore-bounds`) and a weekly live probe | **Working** | `src/authztools/translate/agentcore/bounds.py`, `tools/probes/` |
| AgentCore translator: restricted Cedar, claims as tags, soundness proof (`authztools translate agentcore`) | **Working** | `src/authztools/translate/agentcore/` |
| Google Agent Gateway translator: UAP plan, `accept` and `role-class` modes (`authztools translate google`) | **Working** | `src/authztools/translate/google/` |
| Google preflight and drift, read-only (`authztools google preflight`, `authztools google drift`) | **Working** (recorded API shapes; no dry-run check yet) | `src/authztools/translate/google/live.py` |
| Lake Formation translator: LF-Tags, tag-expression grants, data cells filters, I6 proof (`authztools translate lakeformation`) | **Working** | `src/authztools/translate/lakeformation/` |
| Lake Formation: users in a shared IAM role, with session-tag attributes proved for every value (`role_type`) | **Working** (unconditioned grants only) | `src/authztools/translate/lakeformation/` |
| Lakehouse accounts (`terraform-aws-lakehouse`): the tenant's `attribute_mappings` as tfvars JSON, proved against the module's semantics (`authztools translate lakehouse-abac`, [ADR-0004](docs/adr/0004-lakehouse-policy-authority.md)) | **Working** (enum and `String` session tags) | `src/authztools/translate/lakehouse/` |

Work is tracked with [beads](https://github.com/gastownhall/beads):
`bd ready` lists what is available.

## Install

You need [uv](https://docs.astral.sh/uv/), Rust's `cargo` (1.85 or
newer), `curl` and `unzip`. Supported platforms: macOS and Linux, on
arm64 or x86_64.

```bash
git clone https://github.com/kbrockhoff/authorization-aidlc-tools.git
cd authorization-aidlc-tools
tools/install-toolchain   # cedar 4.15.0, cvc5 1.3.1, dogwood 1.2.1, Ory Keto 26.2.0, cosign 3.1.6 into .tools/ (builds from crates.io; takes minutes)
tools/install-iac         # terraform 1.16.5 for validating emitted IaC (optional; cfn-lint comes with uv sync)
uv sync                   # Python 3.13 environment and locked dependencies
uv run authztools toolchain
```

After the first release, `uv tool install authz-aidlc-tools` (or `pip install
authz-aidlc-tools`) installs the `authztools` CLI from PyPI. The distribution
is named `authz-aidlc-tools` because PyPI reserves `authztools` as too close to
an existing project; the import package and command stay `authztools`. The external tools are still
needed: install them with `tools/install-toolchain` from a checkout of
this repository, or point `$CEDAR`, `$CVC5` and `$DOGWOOD` at the pinned
binaries.

`authztools toolchain` checks every tool against its pinned version and
build features, and prints versions and sha256 digests. Every command
refuses to run on a mismatch. Keto is needed only by `authztools keto
diff`. The tools are found through `$CEDAR`, `$CVC5`, `$DOGWOOD`, `$KETO`,
`$AUTHZTOOLS_TOOLCHAIN_DIR/bin`, a `.tools/bin`
directory in the working directory or an ancestor, or `PATH`.

## Usage

### Translate a ReBAC policy to Ory Keto

The source is a Cedar policy written in a Zanzibar-style encoding:
`Userset` entities stand for `object#relation`, and hierarchy edges stand
for tuples. [`tests/fixtures/rebac/`](tests/fixtures/rebac/) is a complete
example, with nested groups, a folder tree, a ban list and an ABAC
exception.

```bash
uv run authztools translate keto \
  --schema   tests/fixtures/rebac/schema.cedarschema \
  --policies tests/fixtures/rebac/policies.cedar \
  --entities tests/fixtures/rebac/entities.json \
  --out      out/keto
```

```
wrote out/keto: 63 tuples, max_read_depth 22 (needs 19), negated relations flattened: ['banned', 'm_r8_contractor_0']
  untranslatable: R5.purge `context.mfa` (reads request context) -> False
  I6 (Keto model + assumptions => source): proved
```

The output directory contains:

| File | What |
|---|---|
| `namespaces.keto.ts` | OPL namespaces and permits |
| `tuples.json` | relation tuples for the entity snapshot |
| `keto.yml` | Keto config: strict mode on, `max_read_depth` computed from the data, write API bound to loopback. `dsn` is a placeholder to set for your deployment. |
| `keto_model*.cedar`, `model.cedarschema.json` | Cedar model of the generated configuration, used for the soundness proof |
| `summary.json` | machine-readable report: depth, flattened and materialised relations, untranslatable rules, proof result |

The translator also guards against two Keto behaviours found in the
[ReBAC spike](spikes/policy-language/rebac-keto/findings.md):

- **Default depth denies silently.** With Keto's default
  `max_read_depth` of 5, any access path deeper than one group hop is
  denied. The translator sizes the depth from the longest relationship
  chain in the data.
- **Negation fails open when depth runs out.** Keto v26.2.0 can allow a
  banned user when the ban is reached through deeply nested groups. Every
  relation read under `!` is flattened to direct user tuples, so its
  depth is constant.

If either check fails, or the relationship data has a cycle, nothing is
written. Rules that read request context (Keto has none) are folded fail
closed and listed. Attribute conditions are materialised into relations
for this snapshot, using the real Cedar evaluator. That makes the output
snapshot-bound: regenerate it when entity data changes.

Add `--no-proof` to skip the SymCC soundness proof.

### Check the translation against a real Keto

The soundness proof runs on a Cedar *model* of the Keto configuration,
which assumes unbounded read depth. The live check closes that gap. It
starts a local Keto with the generated config, OPL and tuples, and checks
every request in the snapshot (every principal, object, action and boolean
context value) against the real Cedar evaluator:

```bash
uv run authztools keto diff \
  --schema   tests/fixtures/rebac/schema.cedarschema \
  --policies tests/fixtures/rebac/policies.cedar \
  --entities tests/fixtures/rebac/entities.json
```

```
Keto live diff: 288 requests (exhaustive over the snapshot); 0 holes, 0 unexplained gaps, 7 gaps from reported fail-closed rules, 0 errors
```

The check fails on any **hole** (Keto allows, Cedar denies), on any Keto
error, and on any **unexplained gap**: a deny that no reported
fail-closed rule accounts for, such as one caused by running out of read
depth. CI runs it on every change.

### Detect drift in a running Keto

The tool owns every tuple ([ADR-0002](docs/adr/0002-target-gaps-and-ownership.md)).
`keto drift` re-translates the current snapshot and compares the result
with the tuples in a running Keto:

```bash
uv run authztools keto drift --schema … --policies … --entities current-snapshot.json \
  --read-url http://keto:4466
```

Every difference is reported. The run fails on differences that fail
open:

- an **excess grant**: a tuple written outside the tool;
- a **missing exclusion**: a ban tuple that was deleted, or a
  **stale materialised forbid**. For example, a user who became a
  contractor is not yet excluded from confidential objects.

Re-run it whenever tuples or entity attributes change.

### Apply tuples to a deployed Keto

`keto apply` runs preflight checks, then makes the running Keto's tuples
match the translation:

```bash
uv run authztools keto apply --schema … --policies … --entities … \
  --config deployed/keto.yml \
  --read-url http://keto:4466 --write-url http://127.0.0.1:4467 \
  --exposed-url https://keto.example.com   # client-facing address(es)
```

It refuses to write anything (exit 2) when any of these is true:

- the soundness proof does not pass;
- the deployed `keto.yml` has strict mode off (`KETO-STRICT-OFF`): Keto
  would honour tuples written directly against a permit name;
- `max_read_depth` is below what the data needs (`KETO-DEPTH`);
- the write API is not bound to loopback (`KETO-WRITE-EXPOSED`). It has no
  authorization, so anyone who reaches it can grant access;
- the server has not loaded every generated namespace
  (`KETO-NAMESPACES-MISSING`). Keto still reports ready when its OPL fails
  to parse.

`KETO-WRITE-EXPOSED` is the only finding you can accept, with
`--accept KETO-WRITE-EXPOSED`, and only if a network control the tool
cannot see restricts the write API to the apply pipeline.

Changes are applied in a safe order:

1. add missing bans;
2. remove excess grants;
3. add missing grants;
4. remove excess bans.

A half-applied run is therefore never more permissive than both the old
and the new state. Drift must be empty afterwards. Use `--dry-run` to
print the plan without changing anything.

`authztools keto check-config --config keto.yml` runs only the config
checks.

### Check that a running Keto answers as the policy says

Tuples alone do not show which OPL a Keto server evaluates. An OPL-only
policy change leaves every tuple as it was, so drift finds nothing while
the server still answers with the old rules. `keto verify-live` asks the
running Keto every request of the snapshot (principal × object × action).
It compares each answer with the attested OPL and tuples, evaluated
offline:

```bash
uv run authztools keto verify-live --schema … --policies … --entities … --read-url http://keto:4466
```

```
Keto live check: 256 requests; 0 wrongly allowed, 0 wrongly denied, 0 errors
```

It exits 1 when any request is answered differently, or when a permit is
missing from the deployed OPL. `authz-keto.yml` runs it after every apply
and in the scheduled drift job. Deploying `namespaces.keto.ts` and
`keto.yml` to the server is your platform's job; this check confirms it
happened.

### Lint Cedar source policies

```bash
uv run authztools lint cedar --schema schema.cedarschema --policies policies.cedar \
  --entities entities.json --rank classification=0..2 --rank clearance=0..2 --tool-group crm
```

Lint runs on Cedar's own JSON AST (`cedar translate-policy`) and reports
located findings:

| Code | Severity | What |
|---|---|---|
| L0 | error | Cedar cannot parse the policies, or strict validation fails |
| L1 | error | a policy has no `@id` (traceability) |
| L2 | error | a literal compared with a `--rank` attribute is outside its range |
| L3 | error / warning | a permit can match actions added later: unconstrained `action`, or `action in G` for an action group. Error (hole 8b.2) when it can cover `--tool-group` tools |
| L4 | error | entity data: a `--rank` attribute is missing (untagged resource, hole 8a.5) or out of range |
| L6 | error | outside the analyzable fragment: templates, the empty set literal `[]` |
| L7 | warning | a wildcard `like` over a principal attribute that widens access (hole 8b.4) |
| L8 | error | with `--lakeformation-config` in user-in-role mode: a data rule reads a principal attribute that is not a session tag declared with its trusted source (hole 8a.10) |
| L9 | error | with a lakehouse config as `--lakeformation-config`: a data rule reads a session tag whose type or `values` have no lakehouse encoding (hole 8a.10) |
| L10 | error | with a lakehouse config that binds `tenant` or `zone`: a data rule compares a principal attribute with the resource's tenant or zone, or reads a principal attribute of that name; they come from the role and namespace, never a session tag (hole 8a.10) |

`authztools report` runs the same lint. Configure it in `authztools.yaml`
under `lint: {ranks: {classification: [0, 2]}, tool_group: crm}`; the tool
group defaults to the AgentCore target's, and L8 takes its session tags
from the Lake Formation target. The findings go into the report
and SARIF, and back the `T-RANK` and `T-OPENSET` assumptions. The command
exits 1 if there is any error.

### Lint Dogwood temporal rules

Agent-plane rules may use a restricted profile of Dogwood temporal
conditions (`when temporal { … }`). Run lint on the `.dw` files:

```bash
uv run authztools lint dogwood policies.dw   # -v also prints info findings
```

Dogwood checks the file first. Lint then parses each temporal block with a
port of Dogwood's own grammar and reports:

| Code | Severity | What |
|---|---|---|
| DW-TP-1 | error | `tp(t)` outside the past operator in a `count`/`sum`. `formerly within W P && tp(t)` parses as `(formerly within W P) && tp(t)`, so the aggregate counts the wrong timepoints |
| DW-POL-1 | error | `unless temporal`, a `temporal { }` marker inside a Cedar condition, or `!` over a temporal operator: the polarity flips |
| DW-QUOTA-1 | error | more than 3 temporal operators in one policy (AgentCore quota) |
| DW-PROFILE-1 | error | outside the profile: `previous`, macros, `guardrails` |
| DW-SESSION-1 | note | a new caller-chosen session id (empty history) would lift this forbid (rate or budget caps) or could grant this permit. Treat it as defence in depth only ([ADR-0002](docs/adr/0002-target-gaps-and-ownership.md)) |
| DW-SESSION-0 | info | a session reset can only remove access |
| DW-PARSE | error | Dogwood rejects the file, or lint's parser disagrees with Dogwood |

The command exits 1 if there is any error.

### Prove temporal properties (rate, budget, prerequisite)

SymCC treats each lowered temporal condition as a free boolean. It proves
"modulo history", but cannot prove what a rate limit or budget means over
a session. `authztools temporal prove` proves rate, budget and
prerequisite properties of the Dogwood rules
([example](tests/fixtures/dogwood/bounded.yaml)):

```bash
uv run authztools temporal prove --policies policies.dw --properties bounded.yaml
```

```
TP-RATE: proved for every trace (0.03s)
TP-BUDGET: proved for every trace (0.03s)
TP-PREREQ: proved for every trace (0.01s)
```

It tries two methods, in order:

1. **Window-aggregate abstraction: traces of any length.** Every
   `count`/`sum`/`formerly` over a window ending at the current event
   becomes one unknown. The unknowns are related only by facts that hold
   for every trace:
   - a narrower filter or window gives a smaller aggregate;
   - counts are non-negative, and so are sums over non-negative filters;
   - the current event is in every window.

   For T2 the argument is: allowed refunds are a subset of the refund
   attempts, and the forbid caps the attempts. If the abstraction proves a
   property, it holds for every session trace. If it cannot, the result is
   "unknown", never a refutation, and method 2 runs.
2. **Bounded encoding: traces of up to k events.** One session's trace is
   encoded event by event, and a counterexample is replayed with
   `dogwood replay` before it is reported as confirmed.

Each mutation of the reference rules loses exactly the property it breaks:
T2 tripping at 5, a narrower T2 window, a doubled T3 cap, T3 counting
negative amounts, a wider T1 window. The bounded encoding then refutes it.

- **Semantics.** The encoding follows the Dogwood reference evaluator, as
  measured with `dogwood replay`:
  - windows are inclusive, and the current event counts;
  - timepoints are events, so a same-timestamp burst counts every request;
  - denied requests count toward `count` and `sum`.

  Agreement is tested on the spike's traces and on seeded random traces
  around the window edges. In each, the encoding's slot values decide
  Dogwood's own lowered Cedar, and the result is compared with replay.
- **Abstraction of Cedar.** A rule's Cedar condition is a free boolean per
  event, so a proved upper bound holds for the real policy. So is a
  constrained principal or resource scope. A permit with `action in [...]`
  is widened to every action, and a forbid's is narrowed to the actions
  listed. A bounded refutation is reported as confirmed only when replay
  (the config's `replay` section) reproduces it. The replay policy must be
  the proved policy with `hasTag`/`getTag` rewritten as attributes, and
  replay must report no evaluation errors.
- **Time budget.** `--timeout` covers all of a property's solver queries.
- **Profile.** Only lint-clean temporal rules are encoded (`formerly`,
  `count`/`sum` with `tp(t)` inside the past operator, `exists n. agg == n`).
  `since`, `previous`, macros, guardrails and DW-TP-1 shapes are refused
  (exit 2).
- **Assumptions.** One session per trace (AgentCore scopes history to a
  caller-chosen session id: see DW-SESSION-1), and non-decreasing time.
  `dogwood replay` itself accepts decreasing timestamps.
- **In the audit report.** With `temporal: {policies, properties}` in
  `authztools.yaml`, each property is a `trace-property`:
  - `proof` when the abstraction proves it;
  - `tested`, with a domain of "every trace of at most k events", when
    only the bounded encoding does;
  - `violated` with a `history` counterexample and a `replay-trace`
    artifact when replay confirms a refutation.

The command exits 1 if a property is refuted or not decided.

### Declare ReBAC inheritance

In the Cedar ReBAC encoding, inheritance (folder viewers can see the
documents inside) is a `Userset`-in-`Userset` hierarchy edge. Declare it
as a rewrite instead of writing the edges by hand:

```yaml
# rebac.yaml
userset_type: Userset
relations:
  Folder:
    viewer: viewer | parent.viewer   # direct tuples, plus the parent folder's viewers
    banned: banned                   # a ban is not inherited
  Document:
    viewer: viewer | folder.viewer
```

```bash
uv run authztools lint rebac --schema schema.cedarschema --declarations rebac.yaml \
  --entities snapshot.json --materialise snapshot-with-edges.json
```

Lint rejects:

- `REBAC-REWRITE`: a rewrite with `&` or `!`. Cedar's hierarchy is a
  union, so "a ban on a folder blocks inheritance below it" cannot be
  encoded; write the exclusion as a forbid on the object;
- `REBAC-EDGE-UNDECLARED`: a hand-written edge no rewrite derives;
- `REBAC-EDGE-MISSING`: a derived edge absent from a materialised snapshot;
- `REBAC-CYCLE`: cyclic relationship data;
- `REBAC-USERSET-MISMATCH`: an object whose relation attribute does not
  name its own userset.

`tests/fixtures/rebac-derived/` is a complete example.

### Translate data rules to Lake Formation

`authztools translate lakeformation` compiles the data plane to LF-Tags,
TABLE tag-expression grants and data cells filters
([example config](tests/fixtures/reference/lakeformation.yaml)):

```bash
uv run authztools translate lakeformation --schema schema.cedarschema \
  --policies policies.cedar --entities entities.json \
  --config lakeformation.yaml --out lf/ [--account-state account.yaml]
```

- Each LF-Tag key carries one finite resource attribute: an enum, a ranked
  `Long`, a `Bool`, or the presence of an optional attribute. The config
  is refused if a resource attribute is neither a tag nor a catalog link,
  or if a policy names a single catalog resource. LF could not express
  either.
- For every IAM role and permission, the source decides every point of the
  tag lattice. Forbids are compiled by narrowing, and the allowed points
  are packed into tag expressions. Every expression names every key, so a
  resource without a valid tag never matches (8a.5).
- A role that may read only some rows of a row-filtered table gets a data
  cells filter, `region IN (...)`, over the values the source allows.
- **I6**: the plan, re-expressed as Cedar (`lf_model.cedar`), plus binding
  assumptions that pin the named roles and catalog resources to the
  snapshot (`lf_bindings.cedar`), is proved by SymCC to imply the source.
  Completeness is checked exhaustively over the snapshot.
- `--account-state` adds account facts outside the plan, such as
  `iam_allowed_principals: [sales]` (8a.1) or
  `s3_access: {data_engineer: [hr]}` (8a.3). The proof then covers the
  account as deployed, and refutes these holes with a counterexample.

Besides `lf-plan.json` and the Cedar proof files, `--out` gets deployable
forms of the same proved plan:

| File | Deploys |
|---|---|
| `terraform/main.tf.json` | Terraform (JSON syntax, `hashicorp/aws` >= 6.0): LF-Tags, tag assignments, non-grantable tag-policy grants, data cells filters and their grants, data lake admins |
| `cloudformation/lakeformation.template.json` | The same as `AWS::LakeFormation::*` resources. `DataLakeSettings` APPENDs the plan's admins and is retained on stack delete |
| `revoke-iam-allowed-principals.sh` | AWS CLI (8a.1): clears the IAMAllowedPrincipals default permissions, for the catalog and for each database's new tables. Then it revokes the grant on each database and on each of its tables, which are listed when the script runs. A failed revoke counts unless the grant is confirmed absent, and the script exits 1 if anything remains. Run it once |

Data lake settings behave differently in the two tools (measured on a live
account; see [the probe](spikes/platform-probes/lakeformation-settings/README.md)):

- Terraform is authoritative. Apply sets exactly the listed admins and
  clears the IAMAllowedPrincipals defaults; destroy would remove every
  admin, so the resource has `prevent_destroy`. List every admin the
  account needs in `lakeformation.yaml`.
- CloudFormation's `REPLACE` cannot be created on an account whose settings
  have changed, and `APPEND` cannot clear the defaults, so the template
  only adds admins and the script clears the defaults.

The Glue databases and tables must already exist. These files are written
only for a plan whose I6 proof passed; with `--no-proof` or a refuted proof
you get the plan and the Cedar model for diagnosis, but nothing to deploy.
Each tag-policy grant waits for every tag assignment, column overrides
included, and SELECT and DESCRIBE on the same expression are one resource.
`role_arn` must contain `{id}`: two source principals may not share an IAM
role. Two source actions may not map to the same LF permission.

**Users in a shared role** (`role_type`). Often many people assume one IAM
role, say a data analyst role per namespace, and their own attributes
(`department`, `clearance`) arrive as IdP session tags
([example](tests/fixtures/lf-roles/)):

```yaml
principal_type: User
role_type: Role                                   # entity User in [Role]
role_arn: "arn:aws:iam::111122223333:role/{id}"   # {id} is the Role id
session_tags:                                     # attribute -> its trusted source
  department: {source: "saml:https://idp.example.com/metadata"}
  clearance: {source: "saml:https://idp.example.com/metadata"}
```

- Grants go to roles. The snapshot lists roles and catalog resources;
  users are only fixtures for the completeness check.
- A tag point is granted to a role only if the source allows it for a
  member of the role with **every** attribute value. Cedar's partial
  evaluation decides this with the member's attributes unknown.
- Access that depends on a session tag is not granted (fail closed) and is
  reported as a completeness gap: an unconditioned grant would reach every
  user of the role. For conditioned access in a lakehouse account, use
  the `lakehouse-abac` target below.
- Row filters work the same way, per role and table
  ([example](tests/fixtures/lf-roles-rows/)): a row rule on the role
  (US analysts see only US rows) becomes a data cells filter for that
  role, while a row rule on a session tag (a partner's own `regions`)
  cannot be a static filter, so the table is not granted to the role.
- The bindings pin no user attributes, so I6 holds for every session-tag
  value. They also assume that an IAM session is in exactly one role.
- Every session tag needs a `source`. The report lists the assumption that
  session tags come only from that IdP (`T-LF-SESSION`), and lint L8 fails
  on a data rule that reads an undeclared tag.
- `User` must be a member of the role type only, and roles may not nest.

**Lakehouse accounts.** Do not deploy this output to an account managed by
`terraform-aws-lakehouse`: the module and its reconciler are the only
writers of Lake Formation resources there
([ADR-0004](docs/adr/0004-lakehouse-policy-authority.md)). Use
`translate lakehouse-abac` there.

The command exits 1 if I6 is not proved, and 2 if the translation is
refused.

### Translate data rules to a lakehouse tenant

In an account managed by `terraform-aws-lakehouse`, the module and its
reconciler write every Lake Formation resource
([ADR-0004](docs/adr/0004-lakehouse-policy-authority.md)).
`authztools translate lakehouse-abac` writes none. It compiles the policy
into the tenant's `attribute_mappings` (lakehouse feature 004), as a
generated tfvars file ([example](tests/fixtures/lakehouse/)):

```bash
uv run authztools translate lakehouse-abac --schema schema.cedarschema \
  --policies policies.cedar --entities entities.json \
  --config lakehouse.yaml --out lakehouse/
```

```yaml
tenant: sales
principal_type: User
role_type: Role                                   # entity User in [Role]
role_arn: "arn:aws:iam::111122223333:role/{id}"   # eligible principals
method: native_grant                              # or attribute_role
zones: [consumption]
actions: [read, describe]                         # what the module's read-only grant stands for
labels:                                           # lakehouse label -> Cedar resource attribute
  domain: {level: database, attribute: domain}
  sensitivity: {level: table, attribute: classification, values: {public: 0, internal: 1, confidential: 2}}
  "regulation:pii": {level: column, attribute: pii, default: false}
session_tags:                                     # Cedar attribute -> its session tag
  department:
    key: Department
    source: "arn:aws:iam::111122223333:saml-provider/corp-idp"
    drives: domain
    values: {Sales: sales, Finance: finance}      # IdP value -> Cedar value
```

- For each eligible role, session tag and tag value, the policies are
  specialised to that value. Cedar's partial evaluation then decides every
  point of the label lattice, with the user's other attributes unknown. A
  point is mapped only if the source allows it for every value of the
  other attributes, and for every action in `actions` (the module grants
  SELECT and DESCRIBE together).
- Per tag value, the allowed points are packed into mappings. The driven
  label varies with the tag value; `sensitivity_values`, `domains` and
  `regulations` are the mapping's static dimensions. Roles with identical
  mappings share one mapping.
- **Rules that combine session tags** (department **and** level): when a
  tag value's access still depends on another session tag, the policies
  are decided again for every combination of their values. Access that
  holds only for a combination becomes **one** mapping: the first
  attribute drives its label, and the others are ANDed into the same
  grant condition (`require_session_tags = {Level = ["Senior"]}`,
  `native_grant` only). Two single-label mappings would add up and grant
  junior sales staff, or senior staff of any department, what only senior
  sales staff may read; I6 refutes that split. Under `attribute_role` such
  access is not granted and is reported.
- **I6**: the mappings, re-expressed as Cedar with the module's semantics
  (`lakehouse_model.cedar`), plus the bindings, are proved by SymCC to
  imply the source, for every session-tag value.
- Fail closed and reported: combined session tags under `attribute_role`
  or with more than 64 value combinations, writes (mappings are
  read-only), points a mapping cannot select (only data under a
  regulation), and access that holds for one mapped action but not the
  other.
- **Untranslatable rules** ([example](tests/fixtures/lakehouse-reference/),
  the reference data plane; [full analysis](docs/design/lakehouse-untranslatable.md))
  are listed in the report and fail the verdict
  until `acknowledged`:
  - *row filters* (lakehouse D6): a table grant reads every row, so a
    table is mapped only if every row is readable. Each table point is
    decided for a row with unknown attributes. A rule like P4 (regional
    rows) folds its tables closed; bind the trigger to a regulation label
    (`"regulation:regional": {level: table, has: row_region_column}`) so
    the other tables stay mappable. Per-user row filters wait on
    lakehouse sandbox S8.
  - *gates on attributes no mapping carries* (D7), such as
    `principal.pii_access`: the access they govern is not granted. Declare
    a gate as a **condition-only** session tag (no `drives`) where you can:
    it is then ANDed into conditioned mappings, as `Employment=Employee`
    is for the reference's confidential data (P6). With the rule acknowledged, lint L8 on it is a
    warning in the report: no grant depends on the attribute.
  - *writes*: mappings are read-only.
- A session tag encodes an enum, a `String`, a `Long` rank, or a `Set` of
  enums or strings ([example](tests/fixtures/lakehouse-encodings/)). A
  rank's tag values are integers or `sensitivity` names, and its downward
  closure comes from the policy (`clearance` internal reads public and
  internal). A set uses closed tag values that each stand for a whole set.
  One key per set member is refused: the module rejects several keys
  driving one label (004 FR-004, released in v0.6.0). Two session tags
  may not drive the same label either. Lint L9 fails a data rule that
  reads a session tag with no encoding.
- **Tenant and zone** ([example](tests/fixtures/lakehouse-tenants/)):
  `labels` may bind `tenant` and `zone` to enum resource attributes. The
  translator maps only the tenant's own data in its `zones` (another
  tenant's data is neither granted nor a gap), and SymCC proves the
  standard invariant `TENANT.<target>`: model + bindings never reach
  another tenant or zone. The tfvars file is withheld if it fails. Session
  tags may not name or drive tenant or zone, and lint L10 fails a rule
  such as `principal.tenant == resource.database.tenant`.
- `tenants/<tenant>.abac.auto.tfvars.json` sets
  `abac_attribute_mappings = {<tenant> = {...}}` (`variable` in the
  config). It is written only for proved mappings, and `authztools report`
  lists it as an attested subject. terraform-aws-lakehouse v0.6.0 merges
  this variable into the tenant's `attribute_mappings` and ANDs a
  mapping's `require_session_tags` into its grant condition; do not edit
  the file by hand.
- The module renders the reconciler's `desired.json` from the mappings, so
  this target does not write it. Under `native_grant` the reconciler makes
  the grants at run time, so the translation also runs authztools'
  reference of its grant algorithm (equal to the released v0.6.0
  reconciler, grant for grant) on every combination of label values and
  checks it allows nothing the model denies (`reconciler-proof.json`,
  report property `RECON.<target>`). Its grants go to `IAMPrincipals`
  with one eligibility tag per tenant, so under `native_grant` every
  mapping reaches every eligible role of the tenant: a mapping the source
  allows only some of them is not granted, and is reported. `authztools lakehouse check-desired`
  checks a rendered `desired.json` carries exactly the proved mappings, and
  `desired:` on the report target attests it
  ([design](docs/design/lakehouse-reconciler-proof.md)).
- **Other grants in the account** ([example](tests/fixtures/lakehouse-account/)).
  Lake Formation adds every grant together, so static personas, row
  filters and mappings made outside this policy must be proved too.
  `authztools lakehouse account-state` writes them from the module's
  `tenants` input and its `attribute_mappings` output; pass the file as
  `--account-state` (or `account_state:` on the report target), and I6
  proves them with the generated mappings. An exceeding persona is
  refuted with a counterexample, and a persona whose role the source
  does not know is refuted at once. Only reads and describes are proved,
  not writes.

  ```bash
  uv run authztools lakehouse account-state --tenant sales \
    --tenants tenants.auto.tfvars.json --attribute-mappings tf-output.json \
    --plan lakehouse/ --platform-principal "$RECONCILER_ROLE_ARN" \
    --out data/lakehouse-account-state.json
  ```
- **Drift**: `authztools lakehouse drift --plan lakehouse/ --permissions
  perms.json --account-state data/lakehouse-account-state.json` classifies
  `aws lakeformation list-permissions` output, listed by the tenant's
  resources. A grant whose condition ends with the reconciler's marker
  `"lakehouse-abac:<tenant>" == "lakehouse-abac:<tenant>"` is owned if it
  goes to `<account>:IAMPrincipals` with SELECT or DESCRIBE, no grant
  option, and a condition the reconciler writes for one of the tenant's
  native mappings (the eligibility term first). Unmarked grants to the
  account state's personas and platform principals are declared, within
  a reader's permissions.
  Everything else, `IAM_ALLOWED_PRINCIPALS` and another tenant's marker
  fail open (exit 1). Missing reconciler grants are not checked: the
  reconciler works them out from live table tags.

The command exits 1 if I6 is not proved, and 2 if the translation is
refused.

### Translate agent rules to AgentCore Policy

AgentCore Policy accepts a restricted Cedar:

- the principal is `AgentCore::OAuthUser` with no attributes; every JWT
  claim is a **string tag**;
- tools are concrete actions, with no custom action groups;
- the resource is the gateway.

Declare how each user attribute travels as a claim in `agentcore.yaml`
([example](tests/fixtures/reference/agentcore.yaml)):

```yaml
gateway_arn: arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw
principal_type: User
tool_group: crm          # members of this action group are the gateway's tools
sentinels: [crm___future_tool]
claims:
  role: string           # getTag("role") == "…"
  employment: enum       # getTag("employment") == "employee"
  pii_access: bool       # getTag("pii_access") == "true"
  clearance: {kind: rank, values: [0, 1, 2]}
  domains: set           # JSON array text: getTag("domains") like "*\"sales\"*"
```

```bash
uv run authztools translate agentcore --schema schema.cedarschema \
  --policies policies.cedar --config agentcore.yaml --out out/agentcore
```

The translator:

1. selects the agent-plane rules;
2. expands action groups to the current tools;
3. makes number bounds rounding-safe;
4. rewrites attribute tests as tag tests. A test it cannot express is
   folded fail closed and reported, and a permit that folds to `false`
   is skipped;
5. adds fail-closed tag guards: a permit requires every tag it reads, and
   a forbid fires when one is missing.

It then proves soundness with SymCC: the AgentCore output plus the claim
encoding assumptions implies the source, for every tool, including
sentinel tools that do not exist yet. The output is one policy per file,
plus a reconstructed AgentCore schema. That schema is a reconstruction:
AgentCore generates its own schema from the tool manifests.

### Translate agent rules to Google Agent Gateway

Google's egress gateway sees only the agent identity and the tool (its
name and its server-declared annotations). It sees neither the end user
nor the tool arguments. `authztools translate google` emits an IAM Unified
Access Policy plan ([example config](tests/fixtures/reference/google.yaml)):

- a tool whose rules read tool arguments gets no ALLOW. It is denied on
  Google and reported as an acknowledged gap;
- mode `accept` (the default): the same applies to rules on the end user;
- mode `role-class` (opt-in, [ADR-0002](docs/adr/0002-target-gaps-and-ownership.md)):
  each role class gets its own agent identity. An identity is allowed a
  tool only if every member of the class is allowed by the whole source
  policy. The routing of users to identities is recorded as a
  `data-binding` assumption in the trust base;
- unconditional forbids on annotated groups become DENY rules on the
  annotation (`destructive_hint`), which also cover tools added later.
  They are also repeated by name, because annotations are server-declared.

Soundness is checked exhaustively on the snapshot against a model of UAP
evaluation (every user × every tool, including sentinel tools). A plan
bound in `DRY_RUN`, or an ALLOW without a tool condition, is refuted.

### Check a Google Cloud project (preflight and drift)

Both commands are read-only. They take an OAuth access token from
`$GOOGLE_OAUTH_ACCESS_TOKEN`, for example from `google-github-actions/auth`
with `token_format: access_token`. `parent` in `google.yaml` must be
`projects/<number>`.

```bash
uv run authztools google preflight --config google.yaml
uv run authztools google drift --schema … --policies … --entities … --config google.yaml --json drift.json
```

- **`preflight`** refuses (exit 2) when either of these holds:
  - `GOOGLE-BINDINGS-DISABLED`: the managed constraint
    `iam.managed.disableAccessPolicyBinding` is enforced on the project (the Agent Platform pages spell it with a trailing s; that name is tried too);
  - `GOOGLE-BINDING-LIMIT`: the gateway already has 5 other access
    policies bound to it.
- **`drift`** compares the project with the plan:
  - the access policy the tool owns (`policy_id`, default
    `authztools-<mcp_server>`): its rules, compared by meaning rather than
    description or order;
  - that policy's binding to the gateway;
  - other access policies bound to the gateway or the project;
  - classic `roles/iap.egressor` grants in the project's allow policy.

  It exits 1 on drift that fails open: an extra or widened ALLOW rule, a
  missing DENY rule, a missing policy or binding, a foreign policy or role
  that may grant egress, or a classic egressor grant.

Not checked yet, because no documented API was found. `drift` lists
these gaps in its output instead of claiming them:

- whether a policy is in dry run (`authztools-1bp.24`);
- Agent Registry contents (`authztools-1bp.25`);
- egressor grants on individual registry resources;
- bindings at folder or organization level.

### AgentCore number bounds

AgentCore rounds a JSON `number` tool argument to 4 places for the policy
but passes the unrounded value to the tool. So `amount <= 500.0` in a
permit lets the tool receive up to 500.00005. Bounds on number arguments
must therefore be emitted rounding-safe: a permit gets `lessThan` instead
of `lessThanOrEqual`. Exactly 500 is then denied, which is reported as a
completeness gap. Lint an AgentCore policy set for unsafe bounds (hole
class 8b.11):

```bash
uv run authztools lint agentcore-bounds policies.cedar [--exact amount]
```

`--exact PARAM` declares that a parameter never carries more than 4
decimal places. Its bounds are then kept exact, and that declaration is
a trust-base assumption. The behaviour is re-measured weekly on a live
gateway; see [`tools/probes/`](tools/probes/README.md).

### Verify invariants

Declare invariants as SymCC checks in `invariants.yaml`
([example](tests/fixtures/reference/invariants.yaml)). Each check gives:

- a query kind (`implies`, `always-denies`, …);
- an envelope policy, or a TPE-derived one;
- a `where` filter over the schema's request environments.

```bash
uv run authztools verify --schema schema.cedarschema --policies policies.cedar \
  --entities entities.json --invariants invariants.yaml --hygiene --bundle report/
```

```
I1: PROVED   (1 SymCC queries, 0.012s) PII confidentiality
I2: PROVED   (18 SymCC queries, 0.21s) Contractor exclusion
…
hygiene P7: redundant
```

An invariant is proved only if every query is VERIFIED. A refutation's
counterexample is confirmed and minimised before it is written to the
bundle. Errors, unknowns and filters that match no environment fail the
run. `--hygiene` also reports rules that are dead, that may error (an
erroring forbid fails open), or that are redundant.

### Replay a counterexample

When a proof fails, SymCC returns a counterexample. Before it is
reported, it is:

- confirmed with the concrete Cedar evaluator;
- shrunk to a minimal entity slice, with values simplified (SymCC can
  pick numbers such as `9223372036854775806`);
- given readable ids.

It is then written to `evidence/counterexamples/<id>.json` in the
report bundle, together with copies of the schema and policies it was
evaluated against. Anyone with the bundle can replay it:

```bash
uv run authztools explain --bundle report/ --counterexample cx-I2-1
```

The command prints each policy set's decision and determining rules. It
exits 0 only if the recorded violation still reproduces.

### Write the audit report

`authztools report` runs verification, hygiene and the configured
translators, then writes the audit report bundle described in
[docs/design/audit-report.md](docs/design/audit-report.md). It is
configured by an `authztools.yaml`
([example](tests/fixtures/reference/authztools.yaml)); paths in it are
relative to the file.

```bash
uv run authztools report --config authztools.yaml --out audit/
```

```
wrote audit: verdict FAIL (11 properties, 5 findings)
  insufficient-assurance: I6.gcp-agent-gateway (exhaustive < required proof)
```

The bundle contains:

- `report.json`: the canonical report, validated against
  [the schema](docs/design/audit-report.schema.json) before it is written;
- `report.md` and `report.html`: the same content for people to read;
- `findings.sarif`: findings for code scanning;
- `plans/<target>/`: the generated target plans;
- `evidence/`: input copies, TPE envelopes and replayable counterexamples.

With the same inputs and toolchain, a re-run produces the same report
apart from the `run` timestamps and solver durations, and the same
`report_id`. With a `compliance` mapping
([examples](docs/design/examples/compliance/)), each control gets an
evidence status: `met`, `failing`, `incomplete` or `absent`. The status
reflects only this run's evidence; the tool never claims a control is
met. `effective_access: false` skips the principal × resource × action
table, which costs one Cedar call per request.

Targets have a `kind` of `agentcore`, `google`, `keto`, `lakeformation` or
`lakehouse-abac`. A
`lakeformation` target may name an `account_state` file. Each
IAMAllowedPrincipals grant or S3 bypass listed there becomes an error
finding (hole class 8a.1 or 8a.3) and joins the I6 proof. A refuted proof
carries a counterexample you can replay with `authztools explain`.

#### Signing (release profile)

`--profile release` signs the bundle with cosign; `dev` never does. The
attestation, `report.intoto.jsonl`, is an in-toto Statement v1 in a DSSE
envelope (a Sigstore bundle). Its subjects are `report.json` and every
target plan by SHA-256, and its predicate is the report itself. An apply
pipeline can therefore refuse a plan that has no verifying attestation.

```bash
# with a key: a file or KMS URI; signs offline, no transparency log
uv run authztools report --config authztools.yaml --out audit/ --profile release --signing-key cosign.key
uv run authztools attestation verify --bundle audit/ --key cosign.pub

# keyless: Sigstore with the CI's OIDC identity, logged in Rekor (refused outside CI)
uv run authztools attestation verify --bundle audit/ \
  --certificate-identity https://github.com/ORG/REPO/.github/workflows/ci.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`signing: {key: ...}` in `authztools.yaml` sets the key; `COSIGN_PASSWORD`
unlocks an encrypted key file. `attestation verify` checks the signature
against the expected key or identity. It then re-hashes every subject in
the bundle and compares the predicate with `report.json`. It exits 1 on
any difference. CI signs the reference report keyless on every push to
`main` and verifies it against the workflow's identity.

When a **reusable workflow** signs the report, the certificate names the
*called* workflow as its identity, and records the calling repository
and ref in GitHub extensions. Pin both, so that another repository
calling the same workflow cannot produce an accepted report. Use
`--certificate-identity-regexp` to accept any release of the workflow:

```bash
uv run authztools attestation verify --bundle audit/ \
  --certificate-identity-regexp '^https://github\.com/kbrockhoff/authorization-aidlc-tools/\.github/workflows/authz-check\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository my-org/authz-policy \
  --certificate-github-workflow-ref refs/heads/main \
  --subject plans/aws-lf/terraform/main.tf.json
```

`--subject PATH` (repeatable, relative to the bundle) also requires that
file to be an attested subject. An apply job names every file it is about
to deploy, so it cannot deploy a file the signature does not cover.

`--deployed PATH[=SUBJECT]` (repeatable) checks a file **outside** the
bundle, as another repository is about to deploy it: it must have the
digest of an attested subject, named or found by path suffix. The
lakehouse deployment pipeline uses it for its copy of the generated
tfvars:

```bash
uv run authztools attestation verify --bundle audit/ --key cosign.pub \
  --deployed tenants/sales.abac.auto.tfvars.json
# matches plans/<target>/tenants/sales.abac.auto.tfvars.json in the bundle
```

### Access diff between two reports

`authztools diff` shows who gains or loses which actions on which
resources (intent G6). It compares the `effective_access` sections of two
report bundles, typically the pull request's base and head:

```bash
uv run authztools diff --base audit-base/ --head audit/ --json diff.json --markdown diff.md
```

With `P3` (PII columns need `pii_access`) removed from the reference
policy, it prints:

```
**4 gained**, **0 lost**, 0 with changed enforcement; verdict pass → pass.

| Principal | Action | Resource | Granted by | Enforced on |
|---|---|---|---|---|
| `User::"sales_analyst_eu"` | `read` | `Column::"sales.customers.email"` | `P1.column` | `aws-lf` |
| `User::"sales_analyst_eu"` | `read` | `Column::"sales.customers.full_name"` | `P1.column` | `aws-lf` |
…
```

It also lists:

- grants whose enforcing targets changed;
- properties whose result or assurance level changed;
- targets whose plan files or untranslatable rules changed.

The JSON follows `src/authztools/report/access-diff.schema.json`. The
Markdown caps each table at `--max-rows` rows (default 200) for PR
comments. The JSON is always complete.

The diff decides nothing, so it exits 0 whatever changed. It refuses
(exit 2) when either bundle has no computed effective access. An empty
diff would then claim "no access change" without evidence. When the two
entity snapshots differ, it says so, because some of the changes may come
from data rather than policy.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | the soundness proof did not pass; the live diff found a hole, error or unexplained gap; drift fails open; `check-config` has findings; `explain` did not reproduce the counterexample; lint found an error (including `lint agentcore-bounds`); or the `report` verdict is fail |
| 2 | translation or apply refused as unsafe or unsupported, or an invalid `report` configuration; nothing written |
| 3 | toolchain missing, or a tool's version or features do not match the pin |

## Development

```bash
uv run ruff check . && uv run ruff format --check .
uv run pyright              # strict
uv run pytest               # tests marked `toolchain` skip if .tools/ is missing
uv run pytest -m toolchain  # only the tests that run the real binaries
```

CI sets `AUTHZTOOLS_REQUIRE_TOOLCHAIN=1`, so missing binaries fail instead
of skipping. Rules for contributors (and agents) are in
[CLAUDE.md](CLAUDE.md) / [AGENTS.md](AGENTS.md). The main ones:

- Only `authztools.toolchain` runs external tools.
- Every new tool call gets a golden test case.
- Every new check gets a seeded defect that proves it catches something.

## Releasing

Releases are automated with
[release-please](https://github.com/googleapis/release-please)
(`.github/workflows/release.yml`):

1. Merge to `main` with [Conventional Commits](https://www.conventionalcommits.org/)
   (`feat:`, `fix:`, `feat!:` …). release-please opens or updates a
   release PR that bumps the version in `pyproject.toml` and updates
   `CHANGELOG.md`. Before 1.0, `feat` bumps the minor version.
2. Merge the release PR. That tags `vX.Y.Z` and creates the GitHub release.
3. The workflow builds the sdist and wheel once, checks them, attaches
   them with `SHA256SUMS` to the release, and publishes them to
   [PyPI](https://pypi.org/project/authz-aidlc-tools/) with trusted publishing.
4. It also builds the pinned toolchain for `linux-amd64`, `linux-arm64`
   and `darwin-arm64`, and attaches `authztools-toolchain-<platform>.tar.gz`.
   The toolchain's checksums go in `TOOLCHAIN-SHA256SUMS`, named apart from the Python distributions' `SHA256SUMS`, signed keyless
   by `release.yml` on `main` (`TOOLCHAIN-SHA256SUMS.sigstore.json`).

   `tools/fetch-toolchain --version X.Y.Z` installs one of these archives.
   It checks the signer, the archive's digest and that the archive holds
   only files under `bin/`; then it extracts. It exits 1 on any failed
   check, and 3 when there is no archive for the platform.

   On a cache miss, `setup-authztools` uses the archive when its source
   tree is exactly that release tag. It builds from source otherwise, or
   when the archive is missing. `tools/install-toolchain` still checks
   every tool afterwards.

One-time setup: a repository secret `RELEASE_PLEASE_TOKEN` (a fine-grained
token with contents, pull-requests and workflows read/write, so the release PR
can bump the shared workflows and runs CI), a `pypi` environment, and a PyPI
trusted publisher for project `authz-aidlc-tools`, this repository, workflow
`release.yml` and environment `pypi`.

The version lives in `pyproject.toml`; `authztools --version` reads it
from the installed package metadata. Each shared workflow
(`.github/workflows/authz-*.yml`) installs the CLI and toolchain of its own
release. To keep them in step:

- its `authztools-version` input has the release as its default, marked
  `# x-release-please-version`;
- it is listed in `release-please-config.json` `extra-files`, so the
  release PR bumps the default together with `pyproject.toml`.

`tests/test_release_versions.py` fails when a workflow is missing either
one, or when its default differs from the package version.

## Repository layout

| Path | What |
|---|---|
| [`intent.md`](intent.md) | problem, goals, hole classes, success criteria, open questions |
| [`docs/adr/`](docs/adr/) | decisions: Cedar as source language, target gaps and ownership, Python implementation, policy authority in lakehouse accounts |
| [`docs/research/`](docs/research/) | desk research on candidate languages and on each target platform |
| [`docs/design/`](docs/design/) | audit report design and JSON schema; [shared GitHub Actions workflows](docs/design/shared-workflows.md) spec and [plan](docs/design/shared-workflows-plan.md); [what `lakehouse-abac` cannot translate](docs/design/lakehouse-untranslatable.md); [proving the lakehouse reconciler](docs/design/lakehouse-reconciler-proof.md) |
| [`docs/guide/`](docs/guide/) | [setting up a policy repository](docs/guide/policy-repository.md): layout, config, CI, maintenance |
| [`spikes/`](spikes/) | reproducible evidence: language bake-off, Dogwood, ReBAC/Keto, AgentCore probe |
| `src/authztools/` | the tool |
| `tools/install-toolchain` | installs the pinned external tools |
| `tests/` | unit, golden and live-toolchain tests; fixtures copied from the spikes |

## License

[Apache License 2.0](LICENSE).
