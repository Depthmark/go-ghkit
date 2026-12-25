# Changelog

## [0.3.1](https://github.com/Depthmark/go-ghkit/compare/v0.3.0...v0.3.1) (2026-12-25)


### Bug Fixes

* **ratelimit:** double the pause of a repeated secondary limit under load ([#47](https://github.com/Depthmark/go-ghkit/issues/47)) ([08317e9](https://github.com/Depthmark/go-ghkit/commit/08317e9bc72415982187a58c2ab047f8a9a2b697))

## [0.3.0](https://github.com/Depthmark/go-ghkit/compare/v0.2.3...v0.3.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* keep the App JWT and token values out of logs and JSON ([#45](https://github.com/Depthmark/go-ghkit/issues/45))

### Bug Fixes

* follow no redirect with a caller's HTTP client ([#44](https://github.com/Depthmark/go-ghkit/issues/44)) ([1dad112](https://github.com/Depthmark/go-ghkit/commit/1dad11230379dc84413d473a2799112f1d54250c))
* keep the App JWT and token values out of logs and JSON ([#45](https://github.com/Depthmark/go-ghkit/issues/45)) ([c784cd6](https://github.com/Depthmark/go-ghkit/commit/c784cd63d68e8ed30b882621e10028edc27201c4))

## [0.2.3](https://github.com/Depthmark/go-ghkit/compare/v0.2.2...v0.2.3) (2026-12-23)


### Features

* log each installation token for an audit, and ask for repositories by ID ([#39](https://github.com/Depthmark/go-ghkit/issues/39)) ([fee17ee](https://github.com/Depthmark/go-ghkit/commit/fee17ee75b5b1a82f41dd0a3c0750eca8e309c19))

## [0.2.2](https://github.com/Depthmark/go-ghkit/compare/v0.2.1...v0.2.2) (2026-12-19)


### Features

* call GitHub with an installation token through a host-pinned transport ([#29](https://github.com/Depthmark/go-ghkit/issues/29)) ([0b86fd6](https://github.com/Depthmark/go-ghkit/commit/0b86fd6b4e0df65bed42b78171d9b15f193da5fa))
* **checkrun:** fit check-run output within GitHub's limits ([#32](https://github.com/Depthmark/go-ghkit/issues/32)) ([0fdf66d](https://github.com/Depthmark/go-ghkit/commit/0fdf66db64f660d6ded11f50bb0bb518b3084541))
* **ratelimit:** pace each installation's GitHub requests ([#33](https://github.com/Depthmark/go-ghkit/issues/33)) ([04a0960](https://github.com/Depthmark/go-ghkit/commit/04a0960d9a003e9e0fbee49b34a465f34c4f1f19))
* **ratelimit:** report GitHub's rate-limit answer and request ID ([#36](https://github.com/Depthmark/go-ghkit/issues/36)) ([a076b92](https://github.com/Depthmark/go-ghkit/commit/a076b92a0c7437f89a7c57fe0d31e30ada2ba16f))
* run git with an installation token, traced ([#37](https://github.com/Depthmark/go-ghkit/issues/37)) ([8f7d8f0](https://github.com/Depthmark/go-ghkit/commit/8f7d8f00ebca1883c6522aa51eeb41a006496687))
* trace installation token requests and revocations ([#34](https://github.com/Depthmark/go-ghkit/issues/34)) ([84f2e10](https://github.com/Depthmark/go-ghkit/commit/84f2e10e079e5850e1ccd4001e534321124801a6))
* **webhook:** report which secret signed a delivery ([#35](https://github.com/Depthmark/go-ghkit/issues/35)) ([a19e246](https://github.com/Depthmark/go-ghkit/commit/a19e246f511e66f2519c5f32b72c3cc3135a5a45))

## [0.2.1](https://github.com/Depthmark/go-ghkit/compare/v0.2.0...v0.2.1) (2026-12-03)


### Features

* call GitHub as the App through a host-pinned transport, and trace the App JWT ([2929a70](https://github.com/Depthmark/go-ghkit/commit/2929a706f6b95495b0c96f0b55033f1905b0da4a))
* **webhook:** receive deliveries through an http.Handler ([#23](https://github.com/Depthmark/go-ghkit/issues/23)) ([43ae710](https://github.com/Depthmark/go-ghkit/commit/43ae710f5b026cb019b9c1cc93cfe18ec57b5785))
* **webhook:** verify GitHub webhook deliveries ([#22](https://github.com/Depthmark/go-ghkit/issues/22)) ([b44d20e](https://github.com/Depthmark/go-ghkit/commit/b44d20eba40919cd4e56c965fe206b9894368dc2))

## [0.2.0](https://github.com/Depthmark/go-ghkit/compare/v0.1.0...v0.2.0) (2026-12-02)


### ⚠ BREAKING CHANGES

* rename the module to github.com/depthmark/go-ghkit ([#12](https://github.com/Depthmark/go-ghkit/issues/12))

### Code Refactoring

* rename the module to github.com/depthmark/go-ghkit ([#12](https://github.com/Depthmark/go-ghkit/issues/12)) ([96f556d](https://github.com/Depthmark/go-ghkit/commit/96f556d25f4f561afc64223dd1ff31cc0459e677))

## 0.1.0 (2026-12-01)


### Features

* authenticate as a GitHub App from a PEM ([#4](https://github.com/Depthmark/githubauth/issues/4)) ([b819b4e](https://github.com/Depthmark/githubauth/commit/b819b4e591a8581a51391d8498caa9977c842b4f))
