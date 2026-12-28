# Changelog

## [1.10.0](https://github.com/tamga-sh/tamga-c/compare/v1.9.0...v1.10.0) (2026-12-28)


### Features

* add release listing and reads and the package upgrade check for container images ([#68](https://github.com/tamga-sh/tamga-c/issues/68)) ([aab03da](https://github.com/tamga-sh/tamga-c/commit/aab03da71e56bc210a9770f3199ee45924c26475))
* add verified downloads, installation identity and heartbeat sequence ([#66](https://github.com/tamga-sh/tamga-c/issues/66)) ([95bfebb](https://github.com/tamga-sh/tamga-c/commit/95bfebbdd0f0e1f57d4db408568070d38f022563))

## [1.9.0](https://github.com/tamga-sh/tamga-c/compare/v1.8.1...v1.9.0) (2026-12-15)


### Features

* add offline activation ([933490e](https://github.com/tamga-sh/tamga-c/commit/933490ed1d7987cbf03fff0cd1a51c05311f83fe))


### Bug Fixes

* offline follow-ups from the G-INT review (A40, A43, A47) ([abce32d](https://github.com/tamga-sh/tamga-c/commit/abce32d3f1b3fcf2084ce5a9996732353049ba17))

## [1.8.1](https://github.com/tamga-sh/tamga-c/compare/v1.8.0...v1.8.1) (2026-12-11)


### Features

* **testing:** add a test-only ML-DSA-87 signer and signed-artefact builders ([#60](https://github.com/tamga-sh/tamga-c/issues/60)) ([d6b6356](https://github.com/tamga-sh/tamga-c/commit/d6b6356da97bc0bae582fa498defc02fd94b2832))

## [1.8.0](https://github.com/tamga-sh/tamga-c/compare/v1.7.0...v1.8.0) (2026-12-10)


### Features

* verify signatures with ML-DSA-87 under per-format FIPS 204 contexts ([#58](https://github.com/tamga-sh/tamga-c/issues/58)) ([4fb540a](https://github.com/tamga-sh/tamga-c/commit/4fb540a3e4006af8145248cbdd8fc8d883aaff2e))

## [1.7.0](https://github.com/tamga-sh/tamga-c/compare/v1.6.0...v1.7.0) (2026-12-05)


### Features

* **machines:** read how the server rated a fingerprint ([#56](https://github.com/tamga-sh/tamga-c/issues/56)) ([27b620a](https://github.com/tamga-sh/tamga-c/commit/27b620a31431a112211f1939beb28b2c2fd3282c))

## [1.6.0](https://github.com/tamga-sh/tamga-c/compare/v1.5.1...v1.6.0) (2026-12-02)


### Features

* **hardware-fingerprint:** detect a hardware fingerprint on Windows, macOS and Linux ([#54](https://github.com/tamga-sh/tamga-c/issues/54)) ([6ff2a18](https://github.com/tamga-sh/tamga-c/commit/6ff2a18bb43364a043a71caaddf8373f6c492ef4))

## [1.5.1](https://github.com/tamga-sh/tamga-c/compare/v1.5.0...v1.5.1) (2026-12-01)


### Bug Fixes

* **release:** publish SHA256SUMS and build provenance attestations ([#51](https://github.com/tamga-sh/tamga-c/issues/51)) ([6e77db2](https://github.com/tamga-sh/tamga-c/commit/6e77db24f6892b3d88fe30654b952bc1112b6812))

## [1.5.0](https://github.com/tamga-sh/tamga-c/compare/v1.4.0...v1.5.0) (2026-12-01)


### Features

* require license_id and policy_id on every verified machine file ([#48](https://github.com/tamga-sh/tamga-c/issues/48)) ([ab8e4ac](https://github.com/tamga-sh/tamga-c/commit/ab8e4ac10ff8c0112bae1eee2cc22d22afc1d796))

## [1.4.0](https://github.com/tamga-sh/tamga-c/compare/v1.3.5...v1.4.0) (2026-11-30)


### Features

* pin offline files and online validation to a product, machine and moment (2026-11 hardening) ([#46](https://github.com/tamga-sh/tamga-c/issues/46)) ([ee35a16](https://github.com/tamga-sh/tamga-c/commit/ee35a16407fb4139a7d6702b34ca4f5f3b029acf))

## [1.3.5](https://github.com/tamga-sh/tamga-c/compare/v1.3.4...v1.3.5) (2026-09-12)


### Bug Fixes

* replace retired uses/max_uses counter with entitlement metering ([#42](https://github.com/tamga-sh/tamga-c/issues/42)) ([7de782e](https://github.com/tamga-sh/tamga-c/commit/7de782ee319b73f95b1dae3d801053b662139843))

## [1.3.4](https://github.com/tamga-sh/tamga-c/compare/v1.3.3...v1.3.4) (2026-09-05)


### Bug Fixes

* audit D16 key-set ordering and API-patch fallout (1.3.4) ([4e865f6](https://github.com/tamga-sh/tamga-c/commit/4e865f6445cd30c76507c8e8890b402a97847c24))
* **checkout:** verify against every held key before decoding a byte of enc ([bf2a05f](https://github.com/tamga-sh/tamga-c/commit/bf2a05fc977ec99887693d7a88b624e274af4ad5))
* **http:** adopt the machine a FINGERPRINT_TAKEN conflict names without the scoped lookup ([7ed4923](https://github.com/tamga-sh/tamga-c/commit/7ed49234ecdcb2e2c2e23520adcb5b31761064ad))
* map SIGNING_KEY_MISSING and SECRET_KEY_MISSING to appended error codes 41 and 42 ([cd3803d](https://github.com/tamga-sh/tamga-c/commit/cd3803dd674f814b110d1abb46138b4229929e9e))

## [1.3.3](https://github.com/tamga-sh/tamga-c/compare/v1.3.2...v1.3.3) (2026-08-21)


### Bug Fixes

* canonicalise a fingerprint before it becomes a second seat ([6b6dc3e](https://github.com/tamga-sh/tamga-c/commit/6b6dc3ed1c795119ab853badd7362c874724194a))
* keep a file signed before a key rotation verifiable ([0458f9e](https://github.com/tamga-sh/tamga-c/commit/0458f9e46a87ec23cd5f009744e50e7b0f339eb8))
* reach the artifact read and download routes a licence key now has ([61f11c4](https://github.com/tamga-sh/tamga-c/commit/61f11c4a2ca024d7262a3e87316b0faa05e76a78))
* trim every character the rule names, and stop claiming a redirect rule ([6f35a90](https://github.com/tamga-sh/tamga-c/commit/6f35a90786829661be750e89e9376a8fd224c1f0))
* verify across a key rotation, reach the artifact download, and canonicalise a fingerprint ([d3608a5](https://github.com/tamga-sh/tamga-c/commit/d3608a5b27c40ef3b4e1711f1b8eb03f9c46d15b))

## [1.3.2](https://github.com/tamga-sh/tamga-c/compare/v1.3.1...v1.3.2) (2026-08-21)


### Bug Fixes

* keep the FetchContent tag current at release ([8c9ac88](https://github.com/tamga-sh/tamga-c/commit/8c9ac8826eeacc2a9f3f81de052b15a64817f96d))
* keep the FetchContent tag current at release ([b9b1478](https://github.com/tamga-sh/tamga-c/commit/b9b1478c1542139b46910b85004a6dead3d67590))

## [1.3.1](https://github.com/tamga-sh/tamga-c/compare/v1.3.0...v1.3.1) (2026-08-21)


### Bug Fixes

* align the HTTP surface and its docs with the current server contract ([fcdde1e](https://github.com/tamga-sh/tamga-c/commit/fcdde1ea26a604c5936d0f0309d7bb1475f9aebc))
* align the HTTP surface and its docs with the current server contract ([fc78290](https://github.com/tamga-sh/tamga-c/commit/fc782905a6dbacc817be4b5a79980a4322016036))
* document the server behaviour behind the new endpoint surface ([5ab6f2f](https://github.com/tamga-sh/tamga-c/commit/5ab6f2fd6c0263c70aa747a5bb475137c2ce2d93))
* erase the tail of a base64 allocation before freeing it ([2db259e](https://github.com/tamga-sh/tamga-c/commit/2db259e860cbe7b8c02a2ede852c29e1703789ed))
* make the pull-request gate cover a branch's updates too ([4182a23](https://github.com/tamga-sh/tamga-c/commit/4182a23117cb771d0108a357e4b79c006af6341b))
* name both ways the heartbeat window accessor refuses ([4caa44c](https://github.com/tamga-sh/tamga-c/commit/4caa44c6a9d8f7de522be3564e9a7034e6cb0c49))
* narrow activate_machine's response hand-back to the limit path only ([2b19be3](https://github.com/tamga-sh/tamga-c/commit/2b19be3c6b3c6d7f04e37de8863f3132e70d18d8))
* pin the guards the heartbeat and validation contracts promise ([f3a891a](https://github.com/tamga-sh/tamga-c/commit/f3a891a71faee80e2e78a3c5037a5186ae688e14))
* pin the machine-file alg parser against malformed and NUL-bearing algs ([f13687c](https://github.com/tamga-sh/tamga-c/commit/f13687c586ee97a19776ee5caf0c10adacc30370))
* reach the endpoints an embedded client cannot work without ([a779ade](https://github.com/tamga-sh/tamga-c/commit/a779ade65ecd0440b1ae8cf5f14bd04005b9359a))
* reach the endpoints an embedded client cannot work without ([f689034](https://github.com/tamga-sh/tamga-c/commit/f6890344e08674e0645cd405b9011312d6932a4a))
* record why the fingerprint lookup is scoped to one licence ([cf93c64](https://github.com/tamga-sh/tamga-c/commit/cf93c6456e8e347c7a86cc848c5bcaeb3875e6be))
* say which title the gate is reporting on the update path ([477626d](https://github.com/tamga-sh/tamga-c/commit/477626d4f7d7ea39014de0b09f5ef0bceaa3877f))
* verify machine files the server actually produces ([a94f315](https://github.com/tamga-sh/tamga-c/commit/a94f3158cc290c402709f08a8c7ee6fa93adb242))
* verify machine files the server actually produces ([2cfbbfe](https://github.com/tamga-sh/tamga-c/commit/2cfbbfed9199af92cc14fd993db7fc75181a972e))

## [1.3.0](https://github.com/tamga-sh/tamga-c/compare/v1.2.2...v1.3.0) (2026-08-20)


### Features

* rewrite as a native C11 library with the full HTTP surface ([#27](https://github.com/tamga-sh/tamga-c/issues/27)) ([7cd4f4e](https://github.com/tamga-sh/tamga-c/commit/7cd4f4e4bbebd11ffda67d359e427b73ce9635dc))

## [1.2.2](https://github.com/tamga-sh/tamga-c/compare/v1.2.1...v1.2.2) (2026-08-18)


### Bug Fixes

* open release PRs with a GitHub App token and make the vcpkg port installable ([#22](https://github.com/tamga-sh/tamga-c/issues/22)) ([9c24f16](https://github.com/tamga-sh/tamga-c/commit/9c24f168357d30ff176dc551b4aead25a31fba57))

## [1.2.1](https://github.com/tamga-sh/tamga-c/compare/v1.2.0...v1.2.1) (2026-08-18)


### Bug Fixes

* actually install the compiled library, not just the header ([97d8790](https://github.com/tamga-sh/tamga-c/commit/97d879085f4db8e714ee33e931d7e3c6baf258f4))
* correct SDK documentation and align package metadata ([22389f5](https://github.com/tamga-sh/tamga-c/commit/22389f5423196621eaa94dc24ca05b5e34979bb2))

## [1.2.0](https://github.com/tamga-sh/tamga-c/compare/v1.1.1...v1.2.0) (2026-08-13)


### Features

* license-file HKDF + offline format v2 (via tamga-rust delegation) ([fd79a8a](https://github.com/tamga-sh/tamga-c/commit/fd79a8a4e8394b6ea0daff463d6c930efb884b16))

## [1.1.1](https://github.com/tamga-sh/tamga-c/compare/v1.1.0...v1.1.1) (2026-08-12)


### Bug Fixes

* return a length-specific error code instead of NULL_ARGUMENT ([f3aaca9](https://github.com/tamga-sh/tamga-c/commit/f3aaca97904014ebc4190251a6099119cc158a26))
* return a length-specific error code instead of NULL_ARGUMENT ([dd1def8](https://github.com/tamga-sh/tamga-c/commit/dd1def8588a661bf42f42139e7626a76976ad376))

## [1.1.0](https://github.com/tamga-sh/tamga-c/compare/v1.0.1...v1.1.0) (2026-08-12)


### Features

* **ci:** add iOS device + simulator targets to build-native.yml ([50fe00c](https://github.com/tamga-sh/tamga-c/commit/50fe00c7ce8e27781a0191d51b08428e948bff1b))


### Bug Fixes

* **ci:** build ios-arm64 as staticlib-only ([4ef359b](https://github.com/tamga-sh/tamga-c/commit/4ef359b76d230520406335125c52d9a138cc29cc))
* **ci:** pin build-native.yml's checkout to tamga-c explicitly ([885a9ce](https://github.com/tamga-sh/tamga-c/commit/885a9ce25d3f58c11c0df3312d4cda0429b1eff5))

## [1.0.1](https://github.com/tamga-sh/tamga-c/compare/v1.0.0...v1.0.1) (2026-08-11)


### Bug Fixes

* **ci:** explicitly grant contents:write to package-and-attach ([8bb89bd](https://github.com/tamga-sh/tamga-c/commit/8bb89bdbcf7d5a32fcca55743c22164a782e3195))

## 1.0.0 (2026-08-11)


### Features

* implement C test harness and working examples (Sections C-H) ([0bad927](https://github.com/tamga-sh/tamga-c/commit/0bad92720c01a33aac2a9ca855848d602af29e68))
* implement license-file checkout FFI (Section C) ([34d1f65](https://github.com/tamga-sh/tamga-c/commit/34d1f654042806983d844eedd7e6a7ad056d1dd6))
* implement machine-file checkout FFI (Section D) ([2277a7e](https://github.com/tamga-sh/tamga-c/commit/2277a7e7a1e00635a99cb8846cd6df2cdedfe7f2))
* implement offline-proof verify FFI (Section E, partial) ([864d01c](https://github.com/tamga-sh/tamga-c/commit/864d01c1e4cbd34fb95c6dddebdb36461cb94be4))
* implement Section F (memory/lifecycle) + security-reviewer fixes ([992ebcd](https://github.com/tamga-sh/tamga-c/commit/992ebcdb0c316179ca83a2a12cc0a56416733aa1))


### Bug Fixes

* **ci:** allow Unicode-3.0, CDLA-Permissive-2.0, and MPL-2.0 licenses ([e1848c6](https://github.com/tamga-sh/tamga-c/commit/e1848c68f4f9a1cd1062df192ae467fb9ef8ccb3))
* **ci:** depend on tamga-rust via crates.io instead of a local path ([9d606cb](https://github.com/tamga-sh/tamga-c/commit/9d606cb44834404b99a73576d05e18b10d05c40b))
* **ci:** link Windows system libraries into the C test harness ([124b981](https://github.com/tamga-sh/tamga-c/commit/124b9819eb0b5fe324b6629bf05564fbf9ce623e))

## Changelog

All notable changes to this project are documented in this file.

This file is maintained automatically by
[release-please](https://github.com/googleapis/release-please) once the
first release lands — see `.github/workflows/release.yml`. Entries below
this point are generated from Conventional Commits history; do not hand-edit
them once release-please starts managing this file.
