// Package contract is the homelab/1 wire format shared by Atlas, Gluarr and
// Orbit: the vocabularies, the opaque ID syntax, the one time form, the typed
// rev-1 view documents, a strict hand-written decoder, the encoder, the
// value cleaner and the identity-claim normalisers. It holds no Atlas logic;
// it is the part other repositories mirror from the vectors in
// testdata/homelab-1. Standard library only.
//
// What the package guarantees to a reader:
//   - a document is checked as UTF-8 on its raw bytes before any tokenising;
//   - member names match exactly, and a duplicate member anywhere refuses
//     the document (encoding/json would keep the last one silently);
//   - every number is an integer from 0 to 2^53-1, every time is
//     YYYY-MM-DDTHH:MM:SSZ, and a string holding U+FFFD (a lone surrogate
//     escape becomes U+FFFD in Go) refuses the document;
//   - depth, byte size (per page and summed over pages) and every array have
//     caps, enforced while reading; a per-response count cap refuses the
//     document and a per-object cap drops the whole object, never "the
//     first N";
//   - unknown members are ignored and unknown enum values, claim types,
//     attribute keys and attribute values read as their safe reading, counted
//     in Stats.Unknown, which is never a "contract mismatch": a newer writer
//     never breaks an older reader;
//   - a malformed object (a required member absent, of the wrong JSON type,
//     or invalid) is dropped and counted (Stats), and the rest is kept; only
//     the closed list of Refusal codes drops a whole document;
//   - an error carries a code only and never echoes input bytes.
//
// What it guarantees to a writer: Encode writes only rev-1 vocabulary and
// never the all-zero ID, and SelfTest decodes a writer's own output in
// self-test mode, failing on a null, a drop, an unknown value, an optional
// member a reader would drop alone, or the all-zero ID (contract.md
// "Writers"). HoldEligible is the reader's hold rule ("Hold eligibility").
//
// What it does not do: it decides no trust. Who sent a document, and what a
// peer may contribute, come from the transport and the graph package's
// policies, never from payload fields such as `tool` or `scope`.
package contract

// The contract identity and its fixed numbers.
const (
	// Name is the contract major every document of this package carries in
	// its `contract` member.
	Name = "homelab/1"
	// Major is the contract major this package implements.
	Major = 1
	// Rev is the additive revision this package writes.
	Rev = 1
	// MediaType names a homelab/1 document. It is never sent: every
	// signed answer's content type is ContentType.
	MediaType = "application/vnd.homelab.v1+json"
	// ContentType is the HTTP content type of every signed answer, a page
	// or a reason-coded one: the body is ciphertext, and the pairing spec
	// signs it as field 10 of 6.3. Every consumer refuses any other (pairing
	// spec 13.2), so the walk fails bad-response.
	ContentType = "application/octet-stream"

	// MaxInt is the largest integer a document may hold (2^53-1), so Node
	// readers lose no precision.
	MaxInt = 1<<53 - 1
	// MaxDepth is the deepest nesting a document may have; the shapes need 5.
	MaxDepth = 8

	// MaxClaims is the most identity claims one entity may carry.
	MaxClaims = 16
	// MaxAttrs is the most attributes one entity may carry.
	MaxAttrs = 32
	// MaxEvidence is the most evidence items one edge may carry.
	MaxEvidence = 16
	// MaxCounts is the most count keys one event may carry.
	MaxCounts = 8
	// MaxStorage is the most storage entries one placement item may carry.
	MaxStorage = 16

	// MaxValueRunes and MaxValueBytes cap a cleaned attribute value.
	MaxValueRunes = 128
	MaxValueBytes = 512
)
