# Changelog

## [0.2.0](https://github.com/kbrockhoff/authorization-aidlc-tools/compare/v0.1.1...v0.2.0) (2027-01-02)


### Features

* **attest:** verify deployed copies of attested files, for the lakehouse pipeline ([98ea42f](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/98ea42f5931dfe97bba007d01f9d33e9683b7d81))
* **lakehouse:** account state in the I6 proof and drift with reconciler-owned grants ([b2b64ab](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/b2b64ab47fe3ecc0195192ecbe19a766c9c45ed4))
* **lakehouse:** condition-only session tags, faster combination decisions ([ed48e58](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/ed48e580420c920d7de32b2ce405661b509f1999))
* **lakehouse:** fold row filters and attribute gates closed, report them as untranslatable ([db9bc44](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/db9bc4452f7808757662d77940837f4216291c80))
* **lakehouse:** prove the reconciler's grant algorithm and attest desired.json ([cd9ce55](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/cd9ce55ff94f3d354db9b52b1507595dfce27314))
* **lakehouse:** rules combining session tags as one conditioned mapping ([365b211](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/365b2118dc746c17ab268f0f344146c5001f482e))
* **lakehouse:** session-tag ABAC for terraform-aws-lakehouse accounts ([ad1d5f1](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/ad1d5f1142fe831a42c6124a080f7d4d0ae7461d))
* **lakehouse:** session-tag ABAC for terraform-aws-lakehouse accounts ([7e99da6](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/7e99da64b4ce96aa68f2df80c48ce055e84b2136))
* **lakehouse:** session-tag encodings for sets and ranks, lint L9 ([d611bcb](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/d611bcb4ed43ab2eb74db3c48ae878582e40e315))
* **lakehouse:** tenant and zone isolation, never-cross-tenant invariant, lint L10 ([ea574c2](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/ea574c27fc44de62e98196bf8dfd70e1819cee9a))
* **lakehouse:** translate the reference policy with set and rank session tags ([11ae3dd](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/11ae3ddb51b74b5e31ac0334e888c1353446ad6d))


### Bug Fixes

* **lakehouse:** address PR [#18](https://github.com/kbrockhoff/authorization-aidlc-tools/issues/18) review findings ([239da2d](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/239da2d22183f3c5982588b72e0cf8d5e4ba3888))
* **lakehouse:** follow the released terraform-aws-lakehouse v0.6.0 reconciler ([fbd4fd5](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/fbd4fd5ce11e021adb6db29a71526078bfe8be9c))


### Documentation

* **lakehouse:** record terraform-aws-lakehouse v0.6.0 and per-member keys as won't-do ([14b8953](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/14b89533cf874fa5f4c882bf904e385390d0b228))

## [0.1.1](https://github.com/kbrockhoff/authorization-aidlc-tools/compare/v0.1.0...v0.1.1) (2026-12-24)


### Bug Fixes

* deny tag/delete on AgentCore resources tagged bc-deletiondate=never (authztools-1bp.33) ([c1a15c8](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/c1a15c80f251368a41b76089590816a4a43a9b7f))
* split probe environment into development and development-pr ([d980077](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/d9800773124955ca4b1e021d65defae097a22643))
* split probe environment into development and development-pr (authztools-1bp.32) ([c8c8703](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/c8c8703f0f3de822cad55215d698b60b6f253560))
* sync CI probe role policy with deployed version (authztools-wc4) ([d8d59d6](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/d8d59d678e66b82f444e5cc2803a418119a04b12))


### Documentation

* make probe environment setup safe to re-run (authztools-1bp.34) ([f040479](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/f0404793a62c6dd39c638c679cbb7917a47ff647))
* stop probe environment setup if clearing branch rules fails (authztools-1bp.34) ([80a5cda](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/80a5cda5e96c59661bb75eb7622e08d5ce7ccdff))

## 0.1.0 (2026-12-16)


### Features

* AgentCore translator with claims as tags and bridge soundness proof (authztools-53q) ([4c5e230](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/4c5e230673f6928c65628d38f564089e31c14249))
* audit report generator with JSON, Markdown, HTML and SARIF (authztools-2gy) ([bbc293c](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/bbc293cf760d02f79f58606def917891259b6432))
* authz-check reusable workflow for policy repositories (authztools-1bp.2) ([7293f28](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/7293f28ddc7c9b71e4defe7e9f8121ded5fbfa15))
* authz-keto reusable workflow for Ory Keto targets (authztools-1bp.19) ([17b5761](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/17b5761932411f025624bfbc93b595e182427fda))
* authztools diff, access diff between two report bundles (authztools-1bp.4) ([af5ff09](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/af5ff09c15d8beaf28018b11ddcf1989659a5c0c))
* bounded-trace proofs of Dogwood temporal properties, cross-checked with replay (authztools-0p7) ([5bb7f6e](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/5bb7f6e0867180d8795ae482994897141171c48d))
* Cedar source lint over the IR (authztools-b3w) ([2add91b](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/2add91ba73b9cb274a6af4bcb7d678338ad9ef78))
* confirmed, minimal, replayable counterexamples (authztools-5di) ([69698c0](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/69698c0cca769b9e5f69d4078253a9d39963f533))
* Dogwood temporal-profile lint (authztools-3z7) ([538a51d](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/538a51dcd0069e0e0e663d2d1d05807efcba8b00))
* Google Agent Gateway preflight and drift commands (authztools-1bp.13, authztools-1bp.15) ([2396a7e](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/2396a7ea2f4b57f3af554d0add105294c96f191e))
* Google Agent Gateway translator with role-class mode (authztools-emn) ([18428c2](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/18428c2ef886d2dea623f4a7c6d2425f353e9617))
* IR with leaf polarity, fail-closed folding and ReBAC derivations (authztools-nxp) ([2a8363e](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/2a8363e1e6042c41f90a80f7f912b05c82b0cb20))
* Keto apply with deployment safety checks (authztools-75t) ([970607b](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/970607b41cd4178b1257291057de549324131095))
* Keto live differential check and drift (authztools-nst) ([fab5ccc](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/fab5cccfe09b010bac24c2df5f4ad1db2f919c3b))
* Keto translator with depth safety (authztools-x96) ([d6f3aff](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/d6f3affbaee961bfe4a6cab2850e861434eb4fec))
* Lake Formation target in the audit report (authztools-xr8) ([ae7b4c0](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/ae7b4c0f0006c627ea086d5599f41d40de073285))
* Lake Formation translator with I6 proof (authztools-hh7) ([433a160](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/433a160e0808de94c32c578cc55bcca14e745f6d))
* MVP 2 — Cedar lint, Lake Formation target, signed reports, temporal property proofs ([fa3ff8b](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/fa3ff8bfdbb57056e1bae934199eb1b026f9440b))
* Ory Keto as an authztools report target (authztools-1bp.17) ([112c92e](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/112c92e16e4fe36e34e929dac45d8eaa87005a31))
* prebuilt, signed toolchain archives on each release (authztools-1bp.18) ([3806995](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/38069958ef0735aaeb66c699a1d44b2f1c8ae3fd))
* Python package skeleton and pinned toolchain adapter (ADR-0003) ([6a5a167](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/6a5a167fa3fc7563b4c396e985278bb96eabca81))
* Python package, pinned toolchain adapter, and Keto translator with depth safety ([8ed6241](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/8ed6241f8d3a6129046026c0901172a25cd21bb3))
* report lists the Keto target in effective access (authztools-1bp.23) ([7bd20d7](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/7bd20d7c32c996dfbb3f30fa020849c4257d4f64))
* rounding-safe AgentCore number bounds and live probe in CI (authztools-c52) ([1679fb4](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/1679fb4e2d2c41762987e53480e4571460de2b9f))
* shared-workflow foundation: access diff, workflow signer identity, setup action ([1ac1d34](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/1ac1d34433c8ba73ed00a4e2126f446f97725b53))
* sign the audit report with cosign in the release profile (authztools-hxb) ([1071b68](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/1071b681e6e8f96f96ad09f4ab8d5d448d5755a3))
* Terraform and CloudFormation emitters for the Lake Formation plan (authztools-61t) ([95d4e72](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/95d4e72039b465e89d0f08984ce197228cbcae9d))
* unbounded proofs of Dogwood trace properties, reported as trace-property (authztools-oe9) ([bdf6dd4](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/bdf6dd4867f00f8b6139601ad9e1bd41ee8d6266))
* verify command with invariants, hygiene and evidence (authztools-rzv) ([df21db6](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/df21db6fbba0f361d4617059b21b975fd9cd1889))
* verify reusable-workflow signer identity and required subjects (authztools-1bp.3) ([e6d6ece](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/e6d6ecea874745438ddea43dd1187b1042519153))


### Bug Fixes

* address PR [#2](https://github.com/kbrockhoff/authorization-aidlc-tools/issues/2) review findings ([4676359](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/467635945bff4aed63341454d57c88825e518f26))
* address PR [#3](https://github.com/kbrockhoff/authorization-aidlc-tools/issues/3) review findings in report, verify, Keto, AgentCore and probe IAM ([1bc8184](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/1bc818471018b0cd581eb170b8bfe7f08ba76ed4))
* address PR [#5](https://github.com/kbrockhoff/authorization-aidlc-tools/issues/5) review findings in lint, Lake Formation and temporal proofs (authztools-97q) ([5d5cb55](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/5d5cb55f30bc7599ba3496dbea950625cdecab14))
* address PR [#6](https://github.com/kbrockhoff/authorization-aidlc-tools/issues/6) review findings in workflows, Google checks and access diff (authztools-1bp.26) ([696e268](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/696e268ff74d08f1e4b2acfecfda1b633ec13937))
* commit the dogwood replay trace fixture ignored by *.log ([9b4aa90](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/9b4aa90d7f925e8c9dc4788016ac482ca8299d1c))
* install-iac no longer fails with SIGPIPE under pipefail ([58bdead](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/58bdead4432929ee5e8b4d4b15a35ec197691bdb))
* install-iac no longer fails with SIGPIPE under pipefail (authztools-u8n) ([6235e2a](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/6235e2aba0ea9ea4683bbf3429b6a73fe970ab29))
* Lake Formation data lake settings follow measured behaviour; CI validates emitted IaC (authztools-cw1) ([ee3956f](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/ee3956fe2f474c1b97600ff5c225cae8ba95a769))
* Lake Formation IaC applies restrictive changes first (authztools-1bp.8) ([e89aff6](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/e89aff6ffa306dfcb9e358f026f264cf828751b1))
* probe teardown waits for policy deletion; record integer decisions ([e7fcdee](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/e7fcdeebaaecff04ff7d077267ba676ede295af0))
* publish as authz-aidlc-tools and bump uv.lock in release PRs ([78cafc8](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/78cafc8ee83e058719550d1f97c85a8fa32df198))
* publish as authz-aidlc-tools and bump uv.lock in release PRs (authztools-nzl) ([4b6850f](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/4b6850fdcc9816a0c71ee4aeccdefd4804c48ff9))
* **spikes:** address PR review: T3 budget bypass, SMT soundness, gate exit codes ([d5e4ab6](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/d5e4ab6d53892e8f34e35841d0640627e9fb3e44))
* verify the running Keto and the reviewed plan before apply (authztools-1bp.27) ([f08d03e](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/f08d03e8b02cf3c8086b3f83f6b0083dc7518e88))


### Documentation

* accept ADR-0001 (Cedar) and update intent ([a6bd283](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/a6bd2831007fe86cffcf26508712ff6b89035962))
* add ADR-0001 criteria, platform research, and spike inputs ([ba2bb8b](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/ba2bb8bd189d8bebac1333d24667f50ac13f6535))
* ADR-0002 on target gaps, temporal caps and Keto tuple ownership ([8bda394](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/8bda3948db72c8971b4bce72c7bc147723d05c7b))
* ADR-0003 adopts Python as the implementation language ([b4b46a0](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/b4b46a0104870f778c9c37a72b233865ce16b101))
* audit report design, refund invariant, AgentCore decimal probe, ADR-0002 ([4ce0ed3](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/4ce0ed37ae14a0845da499e83e5a88f8a80e4173))
* candidate desk research and confirmed ADR-0001 shortlist ([850a51e](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/850a51e3fcba5f1ae64f857c4c8eeb32a5cac68d))
* design the verification audit report (G3b) ([e94cd8b](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/e94cd8b2dd93214e206e2baa14490603c848c270))
* draft intent for verifiable FGA tooling ([fc603b5](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/fc603b5d644b34204c9fc01e35902a840b124dc5))
* expand intent with agent targets and formal verification ([fc9d3d5](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/fc9d3d527955b0efb0acb663a661f8da3dd5e441))
* explain what authztools does and how to use it ([6b9a122](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/6b9a1227416e3e1b4fd5d18b53b40de9a602b461))
* intent and ADR-0001 source policy language (Cedar + Dogwood, ReBAC, Ory Keto) ([f9b9818](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/f9b98188dccfa7c2c6caa5308123eb754a2a857c))
* resolve audit report OQ [#9](https://github.com/kbrockhoff/authorization-aidlc-tools/issues/9) and add example compliance mappings (authztools-9pq) ([bc40c5e](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/bc40c5ef9a09526bb641aade69980cb528abf11d))
* revise ADR-0001 for Dogwood temporal profile, ReBAC, Ory Keto ([74a4546](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/74a4546f7dd9ed45ecbe75374a3513901475dfb7))
* spec, plan and user guide for shared GitHub Actions workflows per target (authztools-4xr) ([8ea811d](https://github.com/kbrockhoff/authorization-aidlc-tools/commit/8ea811d596fdb3f8ee0b2eb0372a8c7541a0ca58))
