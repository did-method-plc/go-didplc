
# CHANGELOG

All notable changes to this project will be documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Fixed

- accept operations whose `prev` CID is base58btc-encoded

## [0.3.0] - 2026-12-15

This release contains a minor breaking API change: CID types in the public SDK interface changed from `go-cid` to `go-dasl/cid`.

### Changed

- improve JSON encoding strictness with `encoding/json/v2`, deterministic key ordering, and reject unknown fields in ops
- switch from IPFS/IPLD ecosystem DAG-CBOR and CID packages to DASL ecosystem DRISL and CID packages

## [0.2.3] - 2026-12-14

### Changed

- update dependencies
- update minimum Go version to 1.27.3
- replace `NewAtproto()` with `NewRegularOp()`

## [0.2.2] - 2026-02-13

## [0.2.1] - 2026-02-13

## [0.2.0] - 2026-02-13

First version with `plc-replica` implementation.
