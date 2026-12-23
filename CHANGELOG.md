# Changelog

## [0.5.0](https://github.com/verana-labs/verre/compare/v0.4.3...v0.5.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* report a DID document that does not answer as unavailable ([#150](https://github.com/verana-labs/verre/issues/150))

### Bug Fixes

* report a DID document that does not answer as unavailable ([#150](https://github.com/verana-labs/verre/issues/150)) ([b5675bd](https://github.com/verana-labs/verre/commit/b5675bd02c88323d8a0b52231b5e2800c8827057))

## [0.4.3](https://github.com/verana-labs/verre/compare/v0.4.2...v0.4.3) (2026-12-17)


### Features

* verify mldsa65-jcs-2024 Data Integrity proofs ([#146](https://github.com/verana-labs/verre/issues/146)) ([79f329d](https://github.com/verana-labs/verre/commit/79f329da4675839c163a26738d0169e96c0c749f))

## [0.4.2](https://github.com/verana-labs/verre/compare/v0.4.1...v0.4.2) (2026-11-26)


### Features

* support Data Integrity proofs ([#141](https://github.com/verana-labs/verre/issues/141)) ([91aebf2](https://github.com/verana-labs/verre/commit/91aebf2c67865501c75b49566501950e08dd2df1))
* verify mldsa44-jcs-2024 Data Integrity proofs, and fix the missing JSON Schema Credential proof verification ([TR-3]) ([#145](https://github.com/verana-labs/verre/issues/145)) ([4c2cece](https://github.com/verana-labs/verre/commit/4c2cece84ca56a1bd569fee6ac405169f79ab75c))


### Bug Fixes

* serve the W3C JSON Schema meta-schema from a bundled copy and cache schema documents ([#144](https://github.com/verana-labs/verre/issues/144)) ([051b5f8](https://github.com/verana-labs/verre/commit/051b5f8e3ddd51ecda4f64af5d7ff40300465aa9))

## [0.4.1](https://github.com/verana-labs/verre/compare/v0.4.0...v0.4.1) (2026-08-14)


### Bug Fixes

* reject non-JSON-LD input in computeCredentialDigestJCS instead of anchoring an unreproducible digest ([#139](https://github.com/verana-labs/verre/issues/139)) ([859fef5](https://github.com/verana-labs/verre/commit/859fef55fce683bbb19ce38ca8262d676c2cc833))
* select the active Participant instead of the first one covering the instant ([#137](https://github.com/verana-labs/verre/issues/137)) ([127a181](https://github.com/verana-labs/verre/commit/127a18184aea0155ebf628d04ae034af3f4cbb74))
* surface all credentials per-VP instead of collapsing on first failure ([#140](https://github.com/verana-labs/verre/issues/140)) ([bfb1500](https://github.com/verana-labs/verre/commit/bfb1500423f5fac957cb253f20492e6b214de2ce))

## [0.4.0](https://github.com/verana-labs/verre/compare/v0.3.2...v0.4.0) (2026-08-10)


### ⚠ BREAKING CHANGES

* trust resolution according to v4 spec ([#135](https://github.com/verana-labs/verre/issues/135))
* derive the issuance instant from the ledger anchored digest ([#134](https://github.com/verana-labs/verre/issues/134))
* resolve schemas through the vpr scheme and verify participants at the issuance instant ([#131](https://github.com/verana-labs/verre/issues/131))
* replace the v3 permission model with the v4 participant model ([#130](https://github.com/verana-labs/verre/issues/130))
* identify ECS by v4 schema digests ([#120](https://github.com/verana-labs/verre/issues/120))

### Features

* derive the issuance instant from the ledger anchored digest ([#134](https://github.com/verana-labs/verre/issues/134)) ([56de89a](https://github.com/verana-labs/verre/commit/56de89af5b71819761bfab3c4ffce6df1f808ba4))
* gate ECS classification on an ecosystem allowlist ([#124](https://github.com/verana-labs/verre/issues/124)) ([7bb2627](https://github.com/verana-labs/verre/commit/7bb2627caf2344175a48863ff8bcca091b482693))
* identify ECS by v4 schema digests ([#120](https://github.com/verana-labs/verre/issues/120)) ([34ab431](https://github.com/verana-labs/verre/commit/34ab431997abf7261a318d7f0134a662b5733818))
* replace the v3 permission model with the v4 participant model ([#130](https://github.com/verana-labs/verre/issues/130)) ([9619f92](https://github.com/verana-labs/verre/commit/9619f92f0239affb6aa69c1c726c37c06a948e31))
* resolve schemas through the vpr scheme and verify participants at the issuance instant ([#131](https://github.com/verana-labs/verre/issues/131)) ([6134099](https://github.com/verana-labs/verre/commit/613409932077381e2bd066b953049bf41ea3f1be))
* trust resolution according to v4 spec ([#135](https://github.com/verana-labs/verre/issues/135)) ([9047334](https://github.com/verana-labs/verre/commit/904733477c643e9dc2c75c78d1f20c7bd8c0e019))


### Bug Fixes

* accept unpadded base64url JWS signatures ([#121](https://github.com/verana-labs/verre/issues/121)) ([fead46d](https://github.com/verana-labs/verre/commit/fead46d5a718f8048d66a8a5d882579de79c8db1))
* bump resolve-version action ([8e71f34](https://github.com/verana-labs/verre/commit/8e71f345fbd9af9c62bd2eb2f85bb5cf3e0c187e))

## [0.3.2](https://github.com/verana-labs/verre/compare/v0.3.1...v0.3.2) (2026-07-27)


### Features

* expose validity window, raw credential and per-credential failures in TrustResolution ([#117](https://github.com/verana-labs/verre/issues/117)) ([15dbd2b](https://github.com/verana-labs/verre/commit/15dbd2b16b211576de23acf4e2b29acfa48b7322))


### Bug Fixes

* accept spec vpr-schemas-*-vtc-vp linked-VP fragments ([#118](https://github.com/verana-labs/verre/issues/118)) ([b2c25a2](https://github.com/verana-labs/verre/commit/b2c25a21cb08febccc077ba3706fad8fc8dfcd28))
* guard async cache miss in DID trust resolution ([#114](https://github.com/verana-labs/verre/issues/114)) ([dd56b81](https://github.com/verana-labs/verre/commit/dd56b81a0942d8517788c8c8a0e86d6de7009352))
* mark cjs build as commonjs ([#112](https://github.com/verana-labs/verre/issues/112)) ([34ecc7c](https://github.com/verana-labs/verre/commit/34ecc7c9c7e1f18d4b3dab3baa67acc0e7e2eccb))

## [0.3.1](https://github.com/verana-labs/verre/compare/v0.3.0...v0.3.1) (2026-06-16)


### Bug Fixes

* reject revoked permissions during trust resolution ([#109](https://github.com/verana-labs/verre/issues/109)) ([b8cba01](https://github.com/verana-labs/verre/commit/b8cba01f61007a3eb97187191feb139d06718b86))

## [0.3.0](https://github.com/verana-labs/verre/compare/v0.2.6...v0.3.0) (2026-05-12)


### ⚠ BREAKING CHANGES

* enforce didwebvh-ts >=2.7.3 and bypass legacy DID log validation in tests ([#105](https://github.com/verana-labs/verre/issues/105))

### Bug Fixes

* enforce didwebvh-ts &gt;=2.7.3 and bypass legacy DID log validation in tests ([#105](https://github.com/verana-labs/verre/issues/105)) ([0de8e10](https://github.com/verana-labs/verre/commit/0de8e1042bb13dc5f685189eba631b54f65ed17a))

## [0.2.6](https://github.com/verana-labs/verre/compare/v0.2.5...v0.2.6) (2026-04-17)


### Features

* include adapter to verifiablepublicregistry ([#97](https://github.com/verana-labs/verre/issues/97)) ([e31c1d0](https://github.com/verana-labs/verre/commit/e31c1d0f95d8c25c21052737c540ef4c2e77d120))


### Bug Fixes

* solve problem node 22 ([#99](https://github.com/verana-labs/verre/issues/99)) ([7ab9d22](https://github.com/verana-labs/verre/commit/7ab9d2274104df7cb0da3d973102af39f8acec21))

## [0.2.5](https://github.com/verana-labs/verre/compare/v0.2.4...v0.2.5) (2026-03-27)


### Bug Fixes

* include ttl to cache did validation ([#95](https://github.com/verana-labs/verre/issues/95)) ([235fd37](https://github.com/verana-labs/verre/commit/235fd37ae254468c30b61af028c279de9d7fb645))

## [0.2.4](https://github.com/verana-labs/verre/compare/v0.2.3...v0.2.4) (2026-03-09)


### Bug Fixes

* add new context ([#87](https://github.com/verana-labs/verre/issues/87)) ([82fb597](https://github.com/verana-labs/verre/commit/82fb5970fe8d3ebf7176b13ce430e40802edccee))


### Reverts

* release 0.2.4 ([#88](https://github.com/verana-labs/verre/issues/88)) ([#91](https://github.com/verana-labs/verre/issues/91)) ([204f7b0](https://github.com/verana-labs/verre/commit/204f7b0ed721033eb30034b380b35f738381dce6))


### Miscellaneous Chores

* release 0.2.4 ([e57460d](https://github.com/verana-labs/verre/commit/e57460d4a1f76baeb2d3212e72c1262f2902a1f6))

## [0.2.3](https://github.com/verana-labs/verre/compare/v0.2.2...v0.2.3) (2026-03-03)


### Features

* replace boolean cache by instance ([#86](https://github.com/verana-labs/verre/issues/86)) ([9dc3551](https://github.com/verana-labs/verre/commit/9dc3551438c5a72ee26b8a58a44c7949f939e9ae))


### Bug Fixes

* problem dev tag deployment [BUG] ([#85](https://github.com/verana-labs/verre/issues/85)) ([d6fbfae](https://github.com/verana-labs/verre/commit/d6fbfae0828e7965d52f30c19db1e5a58c6c81d3))
* update cd with dev version ([#82](https://github.com/verana-labs/verre/issues/82)) ([30d90f0](https://github.com/verana-labs/verre/commit/30d90f09752aecff86ea37b2289f8a9443011a09))


### Performance Improvements

* improvement parallel signature validation ([#83](https://github.com/verana-labs/verre/issues/83)) ([c3cb7e2](https://github.com/verana-labs/verre/commit/c3cb7e29cc921dd6b67d0fbbd248952a2e1f89bf))

## [0.2.2](https://github.com/verana-labs/verre/compare/v0.2.1...v0.2.2) (2026-03-02)


### Features

* ECS verification with digest ([#76](https://github.com/verana-labs/verre/issues/76)) ([44ef544](https://github.com/verana-labs/verre/commit/44ef5447770d82ad9bd2bb611866405c0b449ade))


### Bug Fixes

* use node16 for compatibility with esm/cjs ([#81](https://github.com/verana-labs/verre/issues/81)) ([3e54a0a](https://github.com/verana-labs/verre/commit/3e54a0af88111e296c00672427e35b84db229db9))

## [0.2.1](https://github.com/verana-labs/verre/compare/v0.2.0...v0.2.1) (2026-02-26)


### Bug Fixes

* signature validation ([#77](https://github.com/verana-labs/verre/issues/77)) ([6c97c7a](https://github.com/verana-labs/verre/commit/6c97c7a5648681427079faec24d0a9f46b5e6297))

## [0.2.0](https://github.com/verana-labs/verre/compare/v0.1.1...v0.2.0) (2026-02-25)


### ⚠ BREAKING CHANGES

* replace Credo Suite with singleton cached resolver for improved performance ([#72](https://github.com/verana-labs/verre/issues/72))

### Features

* replace Credo Suite with singleton cached resolver for improved performance ([#72](https://github.com/verana-labs/verre/issues/72)) ([aa6bebf](https://github.com/verana-labs/verre/commit/aa6bebf3398b51dea9b840661657972709cbc6b9))

## [0.1.1](https://github.com/verana-labs/verre/compare/v0.1.0...v0.1.1) (2026-02-24)


### Bug Fixes

* use effectiveFrom and effective_until to verifyPermission ([#70](https://github.com/verana-labs/verre/issues/70)) ([3108c41](https://github.com/verana-labs/verre/commit/3108c4175871d699d31599c7105ecc1dd34827a3))

## [0.1.0](https://github.com/verana-labs/verre/compare/v0.0.16...v0.1.0) (2026-02-20)


### ⚠ BREAKING CHANGES

* digestSRI calculation ([#59](https://github.com/verana-labs/verre/issues/59))
* replace verifyIssuerPermissions by verifyPermissions function ([#66](https://github.com/verana-labs/verre/issues/66))

### Features

* add logger setup ([#65](https://github.com/verana-labs/verre/issues/65)) ([e3558d8](https://github.com/verana-labs/verre/commit/e3558d85eb101ea7df1efcad95ce7fbe84c0b674))
* add skipDigestSRICheck flag to avoid digest validation ([#64](https://github.com/verana-labs/verre/issues/64)) ([4192a1a](https://github.com/verana-labs/verre/commit/4192a1aba625236c0b6e4276c2dd2e9651d10c55))
* optional credential verification reusage via cache ([#54](https://github.com/verana-labs/verre/issues/54)) ([aba8be2](https://github.com/verana-labs/verre/commit/aba8be29188c98bd3c29ef11b7dd123a699809f5))
* replace verifyIssuerPermissions by verifyPermissions function ([#66](https://github.com/verana-labs/verre/issues/66)) ([c3b2fca](https://github.com/verana-labs/verre/commit/c3b2fca2711a3d98ada4c30caaceeb6f507b3d0a))


### Bug Fixes

* digestSRI calculation ([#59](https://github.com/verana-labs/verre/issues/59)) ([a3bc726](https://github.com/verana-labs/verre/commit/a3bc726686f1e8b6bca0d1611f444e51227a8b77))
* remove getWebDid due legacy did support ([#55](https://github.com/verana-labs/verre/issues/55)) ([15c57a1](https://github.com/verana-labs/verre/commit/15c57a1b8519cf6513c4522f00b57dcfeb4b8044))

## [0.1.0](https://github.com/verana-labs/verre/compare/v0.0.16...v0.1.0) (2026-02-19)


### ⚠ BREAKING CHANGES

* digestSRI calculation ([#59](https://github.com/verana-labs/verre/issues/59))
* replace verifyIssuerPermissions by verifyPermissions function ([#66](https://github.com/verana-labs/verre/issues/66))

### Features

* add logger setup ([#65](https://github.com/verana-labs/verre/issues/65)) ([e3558d8](https://github.com/verana-labs/verre/commit/e3558d85eb101ea7df1efcad95ce7fbe84c0b674))
* add skipDigestSRICheck flag to avoid digest validation ([#64](https://github.com/verana-labs/verre/issues/64)) ([4192a1a](https://github.com/verana-labs/verre/commit/4192a1aba625236c0b6e4276c2dd2e9651d10c55))
* optional credential verification reusage via cache ([#54](https://github.com/verana-labs/verre/issues/54)) ([aba8be2](https://github.com/verana-labs/verre/commit/aba8be29188c98bd3c29ef11b7dd123a699809f5))
* replace verifyIssuerPermissions by verifyPermissions function ([#66](https://github.com/verana-labs/verre/issues/66)) ([c3b2fca](https://github.com/verana-labs/verre/commit/c3b2fca2711a3d98ada4c30caaceeb6f507b3d0a))


### Bug Fixes

* digestSRI calculation ([#59](https://github.com/verana-labs/verre/issues/59)) ([a3bc726](https://github.com/verana-labs/verre/commit/a3bc726686f1e8b6bca0d1611f444e51227a8b77))
* remove getWebDid due legacy did support ([#55](https://github.com/verana-labs/verre/issues/55)) ([15c57a1](https://github.com/verana-labs/verre/commit/15c57a1b8519cf6513c4522f00b57dcfeb4b8044))

## [0.0.16](https://github.com/verana-labs/verre/compare/v0.0.15...v0.0.16) (2025-11-24)


### Features

* Enhance trust-chain resolution and add permission checks ([#45](https://github.com/verana-labs/verre/issues/45)) ([fb1e04d](https://github.com/verana-labs/verre/commit/fb1e04df2a512555c4442d2a6d13130debc16194))


### Bug Fixes

* add validation logic for verifiablePublicRegistries and improve error handling in resolveCredential ([#48](https://github.com/verana-labs/verre/issues/48)) ([71b9935](https://github.com/verana-labs/verre/commit/71b9935926ca6b828e8dcb235050e100275bcd41))
* allow vpr-ecs for essential esquemas ([#40](https://github.com/verana-labs/verre/issues/40)) ([48dbe32](https://github.com/verana-labs/verre/commit/48dbe32448a8f7470ed38a365d2859756e828a17))
* Implement check issuer vt service ([#46](https://github.com/verana-labs/verre/issues/46)) ([db59946](https://github.com/verana-labs/verre/commit/db59946b4ae31590569e37f2c9f169be461eaf0a))

## [0.0.15](https://github.com/verana-labs/verre/compare/v0.0.14...v0.0.15) (2025-09-03)


### Bug Fixes

* proof purpose in verifiable presentations ([#37](https://github.com/verana-labs/verre/issues/37)) ([f7cc8c5](https://github.com/verana-labs/verre/commit/f7cc8c56ea134d78998b7bfb724cda1a3ec1c8f5))

## [0.0.14](https://github.com/verana-labs/verre/compare/v0.0.13...v0.0.14) (2025-08-29)


### Bug Fixes

* perform resolution only on relevant linked vp services ([#35](https://github.com/verana-labs/verre/issues/35)) ([dd28ab8](https://github.com/verana-labs/verre/commit/dd28ab8a53c66a44cc79192c27b33c8d5a62d90e))

## [0.0.13](https://github.com/verana-labs/verre/compare/v0.0.12...v0.0.13) (2025-08-14)


### Features

* add verifiable registry support for known networks with trust status outcome ([#30](https://github.com/verana-labs/verre/issues/30)) ([4c83479](https://github.com/verana-labs/verre/commit/4c834798846439718eb816281156a00cc22a9660))
* use credo resolver by default ([#31](https://github.com/verana-labs/verre/issues/31)) ([6f48f30](https://github.com/verana-labs/verre/commit/6f48f3066fb25144cac2941b354febfbc03ba17e))

## [0.0.12](https://github.com/verana-labs/verre/compare/v0.0.11...v0.0.12) (2025-08-04)


### Features

* add verifyDidAuthorization method ([#27](https://github.com/verana-labs/verre/issues/27)) ([4dd6a91](https://github.com/verana-labs/verre/commit/4dd6a91e5a401b293be3542ad337cdc5aaca5400))

## [0.0.11](https://github.com/verana-labs/verre/compare/v0.0.10...v0.0.11) (2025-07-28)


### Features

* add integration tests and improve schema validation & debugging ([#23](https://github.com/verana-labs/verre/issues/23)) ([48c976b](https://github.com/verana-labs/verre/commit/48c976bc0834d5ce90c5a8808239d017d60ccce1))

## [0.0.10](https://github.com/verana-labs/verre/compare/v0.0.9...v0.0.10) (2025-07-03)


### Features

* update interface output structure and testing ([#17](https://github.com/verana-labs/verre/issues/17)) ([70c08d4](https://github.com/verana-labs/verre/commit/70c08d4875bd6f52ada762a022ef663cb392ec90))

## [0.0.9](https://github.com/verana-labs/verre/compare/v0.0.8...v0.0.9) (2025-07-01)


### Bug Fixes

* Make agentContext a mandatory parameter in DID resolver options ([#14](https://github.com/verana-labs/verre/issues/14)) ([ffdcf94](https://github.com/verana-labs/verre/commit/ffdcf94c8fc68b384b42ead393f08532fcb3f928))

## [0.0.8](https://github.com/verana-labs/verre/compare/v0.0.7...v0.0.8) (2025-06-27)


### Bug Fixes

* add suite signature ([#12](https://github.com/verana-labs/verre/issues/12)) ([24b559c](https://github.com/verana-labs/verre/commit/24b559c03c706738cb3b57641b35206beba9a0ca))

## [0.0.7](https://github.com/verana-labs/verre/compare/v0.0.6...v0.0.7) (2025-06-27)


### Bug Fixes

* make hash compatible with react native ([#9](https://github.com/verana-labs/verre/issues/9)) ([08b6494](https://github.com/verana-labs/verre/commit/08b6494024efb2c37debd0941d31f8808f9acabd))

## [0.0.6](https://github.com/verana-labs/verre/compare/v0.0.5...v0.0.6) (2025-06-26)


### Bug Fixes

* improvement according specs and first deploy ([#6](https://github.com/verana-labs/verre/issues/6)) ([bd6e6fc](https://github.com/verana-labs/verre/commit/bd6e6fc4c52e76f6d399bc61093c88b2ca5c1a2c))

## [0.0.5](https://github.com/verana-labs/verre/compare/v0.0.4...v0.0.5) (2025-06-25)


### Bug Fixes

* improvement package for support cjs oon library ([#5](https://github.com/verana-labs/verre/issues/5)) ([c589d84](https://github.com/verana-labs/verre/commit/c589d84f46c3b0d90b28ec8698ce638e2e718a76))

## [0.0.4](https://github.com/verana-labs/verre/compare/v0.0.3...v0.0.4) (2025-06-25)


### Bug Fixes

* setup npm token for pnpm ([7e02701](https://github.com/verana-labs/verre/commit/7e027011a34a080106df24fdf1cda2c4edd2f95d))

## [0.0.3](https://github.com/verana-labs/verre/compare/v0.0.2...v0.0.3) (2025-06-25)


### Bug Fixes

* ci npm token variable name ([7f3a94b](https://github.com/verana-labs/verre/commit/7f3a94b0bf8de58fb200b3644c7a5d21aaf45de7))

## [0.0.2](https://github.com/verana-labs/verre/compare/v0.0.1...v0.0.2) (2025-06-25)


### Features

* initial validation ([#1](https://github.com/verana-labs/verre/issues/1)) ([28c809a](https://github.com/verana-labs/verre/commit/28c809add1d163810f22f20d55606dacea77e340))


### Bug Fixes

* ci permission an test data ([3d32d96](https://github.com/verana-labs/verre/commit/3d32d96471e3dfc44bf14621c95630f365094958))
