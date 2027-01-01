# Changelog

All notable changes to the IronFix workspace are recorded here. Versions
follow [Semantic Versioning](https://semver.org/); while the workspace is at
0.x, a change that breaks behaviour or the public API takes a minor bump.

## Unreleased

- `ironfix-fixp` (and `ironfix-engine` with the `fixp` feature) depend on
  `ironsbe-core` 0.9 instead of 0.8 (#247), so a project can use IronFix's
  FIXP session and IronSBE 0.9 codecs with a single `ironsbe-core` in its
  dependency graph. The SBE primitives IronFix uses (`MessageHeader`,
  `VarDataHeader`, `ReadBuffer`, `WriteBuffer`) are unchanged in 0.9, so FIXP
  wire format and session behaviour do not change. No `ironsbe-core` type
  appears in IronFix's public API, and `cargo-semver-checks` finds no break
  in `ironfix-fixp` or `ironfix-engine`: this fits a patch release.

## 0.6.0 (2026-11-27)

A sans-IO consumer can now build the session core and the synchronous store
without `tokio`, and no IronFix crate pulls `chrono` by default. Breaking
changes are listed first.

### Breaking: chrono is an opt-in feature of ironfix-core (#225)

RUSTSEC-2026-0543 marks `chrono` unmaintained. With default features no
IronFix crate has `chrono` in its normal dependency graph; this change needs
a minor bump (0.6.0).

- `Timestamp::to_datetime` and `TryFrom<chrono::DateTime<Utc>> for
  Timestamp` are behind the new `chrono` feature of `ironfix-core`, off by
  default. Migration: enable `ironfix-core/chrono`, or use the new calendar
  API below.
- New on `Timestamp`, no dependency: `date`, `year`, `month`, `day`, `hour`,
  `minute`, `second`, `nanosecond`, `iso_weekday`, `as_unix_seconds`,
  `from_unix_seconds`, `from_unix_parts` and the checked
  `from_utc_ymd_hms_nanos` (a `23:59:60` leap second folds onto the next day,
  as the chrono conversion did). New `TimestampError::CivilFieldOutOfRange`.
- The UTCTimestamp formatters use hand-written civil-date arithmetic and stay
  byte-identical to chrono and allocation-free; the tests keep chrono as a
  dev-dependency to prove it.

### Breaking: ironfix-store `async` feature (#221)

`MessageStore`, `SyncStoreAdapter`, `FileStore` and the async half of
`MemoryStore` are behind the new default `async` feature. With
`default-features = false` the crate builds `SyncMessageStore` and
`MemoryStore` without `tokio` or `async-trait`. Migration: a crate that set
`default-features = false` and uses the async surface adds
`features = ["async"]`. `make check-store-deps` gates it.

### ironfix-sofh `codec` feature (#220)

The `tokio-util` `Decoder`/`Encoder` impls on `SofhCodec` are behind the new
default `codec` feature; new sync methods `decode_frame`, `decode_frame_eof`,
`frame_slice`, `frame_slice_eof`, `encode_frame` and `encode_payload` work
without it. A crate that set `default-features = false` adds
`features = ["codec"]` to keep the tokio impls.

### ironfix-session

- `tokio` removed from its dependencies (#219); `make check-session-deps`
  checks the resolved graph against an allowlist.
- Fail-closed store policy in the sans-IO core (#224):
  `StoreFailurePolicy`, `StoreGate` and `PersistedCounters` now live in
  `ironfix-session`; `ironfix_engine::StoreFailurePolicy` is a re-export.
- Capture points in the sans-IO core (#223): the `capture` module and the
  `FrameCapture` trait report inbound verdicts and outbound writes for any
  driver. `FrameObserver` gains `on_inbound_verdict` (default no-op) and
  `Observation::frame_id`. Only `Accepted` means a sequence number was
  consumed; `AcceptedAhead` is a routing verdict.

### ironfix-store `PendingStore` (#222)

A bounded submit/poll wrapper that owns a `SyncMessageStore`: `submit` and
`submit_target` never block (`Full`, `Busy`), `poll_durable` reports
progress, resend reads return only frames both durable and marked sent with
`mark_sent`, and it fails closed after the first failed write. Not wired into
either engine.

## 0.5.3 (2026-11-13)

Both changes below are backward compatible; `cargo-semver-checks` finds no
API break, so this is a patch release.

### Changed: chrono without default features (#213)

- The workspace depends on `chrono` with `default-features = false` and only
  `std` and `serde`. `ironfix-core` uses chrono's types only and never reads
  the clock, so no IronFix crate turns on chrono's `clock`, `now`,
  `wasmbind` or `oldtime` in an application's build any more. An
  application that wants `Utc::now()` enables `clock` on its own `chrono`.
- `make check-chrono-features` (CI, `tests.yml`) fails if any of those
  features comes back for `ironfix-core`, or for `ironfix-engine` with
  default or all features.
- `ironfix-store`: `Command::is_probe` is written so the current stable
  clippy (`needless_bool`) passes; no behaviour change.

### Added: an application can hold its reply to a peer Logout (#214)

- Opt in with `with_peer_logout_hold(true)` on `Initiator`, `Acceptor` or
  `EngineBuilder`; without it nothing changes, and the reply goes out as
  soon as `from_admin` accepts the Logout. With it, the new
  `Application::on_peer_logout` (default: `LogoutHold::Reply`) runs on the
  dispatcher after `from_app` has returned for every earlier application
  message. Returning `LogoutHold::Hold` keeps the reply back until the
  application calls the new `Connection::reply_logout`, so a report it
  queued with `Connection::send` before that call is on the wire before the
  reply. The session's `logout_timeout`, counted from the Logout's arrival,
  ends a hold the application never releases. While the reply waits, the
  session stays Active for writes (sends, heartbeats, an owed resend), and
  application messages the counterparty sends after its Logout are logged,
  their sequence numbers consumed, and not delivered to `from_app`. Both
  additions are backward compatible: `on_peer_logout` has a default body.

### Dependencies

- `tokio` 1.54, `parking_lot` 0.13 (used only inside `ironfix-session`,
  `ironfix-store` and the examples; no `parking_lot` type is in a public
  API), and the dev-only `dhat` written as `0.3` instead of `=0.3.3`. Every
  other dependency was already at its latest stable release.

## 0.5.2 (2026-11-12)

- `ironfix-fixp` (and `ironfix-engine` with the `fixp` feature) depend on
  `ironsbe-core` 0.8 instead of 0.7, so a project can use IronFix's FIXP
  session and IronSBE 0.8 codecs with a single `ironsbe-core` in its
  dependency graph. The SBE primitives IronFix uses (`MessageHeader`,
  `VarDataHeader`, `ReadBuffer`, `WriteBuffer`) are unchanged in 0.8, so FIXP
  wire format and session behaviour do not change. No `ironsbe-core` type
  appears in IronFix's public API, and `cargo-semver-checks` finds no break
  in `ironfix-fixp` or `ironfix-engine`: this fits a patch release.
- Every published crate ships the MIT `LICENSE` file, and
  `make check-licences` fails if a crate that declares MIT publishes none or
  one that differs from the workspace `LICENSE`.

## 0.5.1 (2026-10-22)

Released as a patch by owner decision. `cargo-semver-checks` against 0.5.0
finds no API break in any package, but the embedded dictionaries change
behaviour (below). Pin `=0.5.0` to keep the QuickFIX-based dictionaries.

### Changed: published licences are declared and checked (#202)

- `ironfix-dictionary` declares `license = "MIT AND Apache-2.0"`: its code is
  MIT and the FIX Orchestra repositories it embeds are Apache-2.0
  (`spec/orchestra/LICENSE`, shipped in the crate). Every other crate stays
  `MIT`.
- `make check-licences` (CI, `lint.yml`) lists what each publishable crate
  publishes and fails on a licence file or vendored specification the
  crate's `license` does not declare, and on any QuickFIX or FIXP
  specification content. It replaces `make check-package-fixp`, kept as an
  alias.
- `deny.toml` and a `cargo deny check licenses` CI job allow MIT and
  Apache-2.0 for dependencies, plus five named permissive exceptions
  (Unicode-3.0, BSD-3-Clause, ISC).

### Changed: embedded dictionaries come from FIX Orchestra (#201)

`ironfix-dictionary` no longer ships QuickFIX content. `Dictionary::fix42()`,
`fix44()`, `fixt11()` and `fix50sp2()` keep their names, signatures and
caching, but are now built from the FIX Trading Community's FIX Orchestra
repositories (Apache-2.0, vendored verbatim under
`ironfix-dictionary/spec/orchestra/`). FIX 5.0 SP2 is derived from FIX
Latest by pedigree. `Dictionary::from_quickfix_xml` stays for your own
QuickFIX files.

**Semver impact: released as a patch (0.5.1), by owner decision.**
`cargo-semver-checks` reports no API break against 0.5.0, but the
dictionaries answer differently, so a `cargo update` within 0.5 changes
validation results and generated code. Pin `=0.5.0` to keep the QuickFIX-based
dictionaries. Every difference is listed in
`doc/orchestra_differences.md`; the ones users observe:

- **FIX 5.0 SP2 validates more strictly.** 1233 more fields carry an
  enumeration, so a value outside it is `ValidationError::InvalidEnumValue`
  when validation is on. 141 fields are no longer defined (86 added by FIX
  Latest after FIX 5.0 SP2, 55 deprecated by FIX 5.0 SP2, among them
  `Signature(89)`); a message carrying one reports `UnknownTag`.
- **FIX 5.0 SP2 is a complete dictionary.** It defines the standard header,
  the trailer and the session messages. Composed with FIXT 1.1 nothing
  changes; validated alone, a complete message now passes instead of every
  header tag being reported.
- **FIXT 1.1 defines the Logon `NoMsgTypes(384)` group** and enumerates
  `DefaultApplVerID(1137)`, `MsgType(35)` and `RefMsgType(372)`. A Logon
  carrying the group now validates; an unknown `DefaultApplVerID` is
  `InvalidEnumValue`.
- **Field types change**: FIX 4.4 `MassCancelRejectReason(532)` and
  `LegAllocAcctIDSource(674)` are `Int` (were `String`).
- **Names change**: `HaltReason(327)` in every version; FIX 4.2 `IOIID(23)`,
  `QuoteAckStatus(297)`, `AllocationAck (P)`; FIX 5.0 SP2
  `DerivativeOptPayoutAmount(1225)`, `RateSourceReferencePageHeading(2412)`,
  `RoutingArrangementIndicator(2883)`,
  `ContraRoutingArrangementIndicator(2884)`, `ExecutionAcknowledgement (BN)`,
  `MassQuoteAcknowledgement (b)`. `Dictionary::get_field_by_name` and
  generated identifiers follow.
- **More fields are required** in some messages, mostly the count tag of a
  block Orchestra holds as a required group (`NoPartyIDs(453)` in several
  FIX 4.4 and 5.0 SP2 messages).
- **Generated code changes shape.** Orchestra holds blocks such as `Parties`
  as groups: `ironfix-codegen` emits per-message entry types and views
  (`NewOrderSingleNoPartyIDsEntry`) where it emitted a shared component
  (`Parties`).
- **Crate size and first load.** The published `ironfix-dictionary` crate
  grows (the FIX Latest repository is 8.6 MB uncompressed), and first loads
  take longer; see the #201 pull request for the figures.

### Added (#200)

- `Dictionary::from_orchestra_latest_xml(xml, Version::Fix50Sp2)` derives a
  FIX 5.0 SP2 dictionary from a FIX Latest Orchestra repository.
  `Dictionary::from_orchestra_xml` still rejects FIX Latest. Minor.
- `Dictionary::from_orchestra_xml` loads the FIX Trading Community's FIXT
  session repository (which declares `FIX.5.0SP2_EP247`) as FIXT 1.1, maps a
  data field's `lengthId` to a `Length` field, and marks the session
  message types admin in a repository that gives its messages no category
  (FIX 4.2). Minor.

### Fixed (#200)

- `Validator::for_session` admits, for a field both the transport and the
  application dictionary enumerate, the values of either; a transport that
  lists only the session message types for `MsgType(35)` no longer rejects
  every application message. Patch.
