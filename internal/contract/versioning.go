package contract

// VersionFloor is a reader's version floor for one (pair, bundle)
// (contract.md "Versioning", item 5): the version the reader asked for,
// below which a page is refused (view-version). It is 1 until the reader
// sends a POST bundles carrying `name=n`; then it stays unchanged until the
// reader accepts a page of that bundle with `view_v` >= n on that pair, and
// is n from then on. A pending POST never raises it. Each POST replaces the
// pending one, so the latest POST's n counts; a POST at or below the floor
// leaves nothing pending, so the floor never goes down. A page above the
// floor, of the same major, is read and is no mismatch, since a provider
// upgrade may have moved the grant. The zero VersionFloor is a pair's floor
// at its first pairing. Pin: versioning/floor.json.
type VersionFloor struct {
	floor   int64
	pending int64
}

// Floor returns the version floor (at least 1). Options.ViewV takes it.
func (f *VersionFloor) Floor() int64 { return max(1, f.floor) }

// Pending returns the version of the reader's latest POST bundles that no
// accepted page has reached yet, or 0.
func (f *VersionFloor) Pending() int64 { return f.pending }

// Post records that the reader sent a POST bundles carrying this bundle at
// version n (n >= 1). It never changes the floor: n replaces any pending
// version, and one at or below the floor leaves none pending.
func (f *VersionFloor) Post(n int64) {
	switch {
	case n > f.Floor():
		f.pending = n
	case n >= 1:
		f.pending = 0
	}
}

// Page records a page of this bundle on this pair with `view_v` k and
// reports whether the reader reads it: false means it is refused
// (view-version) and changes nothing. A read page with `view_v` at or above
// a pending POST's version makes that version the floor.
func (f *VersionFloor) Page(k int64) bool {
	if k < f.Floor() {
		return false
	}
	if f.pending > 0 && k >= f.pending {
		f.floor, f.pending = f.pending, 0
	}
	return true
}
