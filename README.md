
`go-didplc`: Go implementation of DID PLC method
================================================

**NOTE:** This codebase is pre-v1.0, there may be breaking API changes.

DID PLC is a self-authenticating [DID](https://www.w3.org/TR/did-core/) which is strongly-consistent, recoverable, and allows for key rotation. See <https://web.plc.directory> for details.

## Requirements

Go 1.27 or later: ML-DSA rotation keys use the standard library's `crypto/mldsa`. FIPS builds need FIPS 140-3 module v1.26.0 or later; the certified module v1.0.0 (`GOFIPS140=v1.0.0`) has no ML-DSA, and `plc-replica` refuses to start under it.

## License

This project is dual-licensed under MIT and Apache 2.0 terms:

- Apache License, Version 2.0, ([LICENSE-APACHE](https://github.com/ipfs/kubo/blob/master/LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](https://github.com/ipfs/kubo/blob/master/LICENSE-MIT) or http://opensource.org/licenses/MIT)

Downstream projects and users may chose either license, or both, at their discretion. The motivation for this dual-licensing is the additional software patent assurance provided by Apache 2.0.

Bluesky Social PBC has committed to a software patent non-aggression pledge. For details see [the original announcement](https://bsky.social/about/blog/10-01-2025-patent-pledge).
