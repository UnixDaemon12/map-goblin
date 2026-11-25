// Package graph is Atlas's pure graph core: scopes and confinement, batch
// ingest, the stale-rule state machine, merge and identity, ID assignment,
// entity derivation, the confinement check and the immutable Graph that
// impact and path walk (design sections 2 to 4 and 6).
//
// The package is pure. It reads no clock, no randomness and no files, and
// it logs nothing: every time arrives as a contract.Time value, the ID key
// is passed in, and identical inputs give byte-identical results. A test
// (TestPureImports) pins the imports that keep it so.
//
// Errors and diagnostics carry codes, counts and IDs only, never labels,
// native keys, claim values or attribute values, which can hold names,
// addresses and MACs.
//
// Data enters only through a Batch made for a Scope. A Batch has no scope,
// class, confidence or ID fields that a caller could set: trust comes from
// the Scope (the transport), and strengths come from the source type's
// table. A peer's IDs are peer-local and never looked up among Atlas's.
package graph
