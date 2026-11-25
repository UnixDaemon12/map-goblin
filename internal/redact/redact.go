// Package redact removes secrets from text that came from another service
// (log lines, exception messages, URLs) before Atlas shows or stores it.
//
// It is deliberately blunt: every URL (any scheme, also JSON-escaped) loses
// its query string, fragment, user name and password, long letter-and-digit
// path parts (tracker passkeys), long hex runs (API keys, tokens, hashes;
// also glued to a word by "_" or a letter when they hold a digit and a
// letter a-f), long base64 runs (keys) and PEM private keys are replaced,
// and bearer tokens, Authorization and Cookie headers (also as a JSON
// array, in a Python dict, a Ruby hash and PHP's print_r, not in PHP's
// var_dump) and key=value secrets (also key => value, the name in double
// or single quotes, also escaped) are masked. A
// URL whose user info its match cannot hold (a "]", quote or space in the
// password, also as its first character) loses everything from its scheme
// to the "@" that ends the user info; a user:password@host written without
// a scheme keeps only the user name and host, also in compact JSON. A
// secret-named "name: value" is masked to the end of the line, so a
// passphrase of several words goes whole. Host names, paths and names
// (snake_case, kebab-case, release names) stay, because they are the
// evidence a diagnosis needs.
package redact

import (
	"net/netip"
	"regexp"
	"strings"
)

// quoted is a quoted value with backslash escapes. One with no closing
// quote runs to the end of the line.
const quoted = `"(?:[^"\\\n]|\\.)*\\?(?:"|$)|'(?:[^'\\\n]|\\.)*\\?(?:'|$)`

// escQuoted is a value in escaped quotes, \"...\" or \'...\' (a string
// inside a JSON string, whose own escapes are doubled: \\\" is a quote in
// it, \\\\ a backslash).
const escQuoted = `\\"(?:[^\\\r\n]|\\\\\\\\|\\\\\\"|\\\\[^\\"\r\n]|\\[^\\"\r\n])*\\"|\\'(?:[^\\\r\n]|\\[^\\'\r\n])*\\'`

var (
	// A URL runs to the next space, quote, angle bracket or "]". Its path
	// may hold parentheses (Sonarr writes "/(removed)" into paths and
	// "apikey=(removed)" into queries), so they are kept, and only an
	// unbalanced closing one at the end is left to the message. JSON writes
	// "https:\/\/host"; a magnet link has only a query.
	urlRE    = regexp.MustCompile(`(?i)\b(?:[a-z][a-z0-9+.-]*:(?://|\\/\\/)|magnet:\?)[^\s"'<>\]]+`)
	schemeRE = regexp.MustCompile(`(?i)\b(?:[a-z][a-z0-9+.-]*:(?://|\\/\\/)|magnet:\?)`)
	// hexRE is a hex run that stands alone as a word (passkey uses it);
	// hexRunRE finds every run of 24 or more hex digits, and hexRuns
	// decides which go.
	hexRE    = regexp.MustCompile(`(?i)\b[0-9a-f]{24,}\b`)
	hexRunRE = regexp.MustCompile(`[0-9A-Fa-f]{24,}`)
	bearerRE = regexp.MustCompile(`(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]+)`)
	// The whole value of an Authorization or Cookie header is secret. A
	// known scheme word stays, as evidence. The value may be the first
	// element of an array, as json.Marshal writes an http.Header
	// ("Authorization":["Token X"]), json.MarshalIndent (a line break after
	// the "[") and Go's %#v ("Authorization":[]string{"Token X"}), and the
	// quotes may be JSON-escaped (JSON inside a JSON string). The name and
	// the value may be in single quotes too, as Python prints a dict
	// ({'Authorization': 'Token X'}), and "=>" separates them in a Ruby or
	// PHP hash. The name may have a prefix ending in "_" or "-" (PHP's
	// $_SERVER["HTTP_AUTHORIZATION"]) and a "]" after it (print_r's
	// [HTTP_AUTHORIZATION] => x). A value in double quotes, or in none,
	// ends at a double quote, escaped or not, or at the line's end; one in
	// single quotes at a single quote. maskAuth masks the value group of
	// the branch that matched.
	authRE = regexp.MustCompile(`(?im)\b((?:[\w-]*?[_-])?(?:proxy-)?authorization\\?["'\]]?[ \t]*(?:=>|[=:])[ \t]*(?:\[\]string\{[ \t]*|\[\s*)?)` +
		`(?:(\\?')(` + authScheme + `)?((?:[^\r\n'\\]|\\[^'\r\n])+)` +
		`|(\\?"?)(` + authScheme + `)?((?:[^\r\n"\\]|\\[^"\r\n])+))`)
	// A Cookie or Set-Cookie header's value, to a double quote or the
	// line's end. A value never starts with ">": "=>" (a Ruby hash,
	// {"Cookie"=>"x"} or {:cookie=>"x"}) is kvRE's separator, and kvRE
	// masks the quoted value after it, as it does the single-quoted forms.
	cookieRE = regexp.MustCompile(`(?im)\b((?:set-)?cookie"?[ \t]*[=:][ \t]*"?)([^\r\n">][^\r\n"]*)`)
	// The name may have a prefix (access_token, x-api-key), may be quoted
	// as in JSON ("password":) or as Python prints a dict ('password':),
	// and the value may be quoted too. "=>" counts as "=" (a Ruby or PHP
	// hash: "password" => "x", 'password' => 'x', [password] => x), and a
	// name may end in "]" before it (PHP's print_r, a form's
	// user[password]=x). The quotes may be escaped, the value's too (a
	// Ruby hash in a Docker json-file line: {\"password\"=>\"x\"}).
	// Anything glued to a quoted value goes with it. After "=" an unquoted
	// value ends at a space or a separator (a query, a cookie list); after
	// ":" it runs to the end of the line, so "password: correct horse
	// battery staple" goes whole.
	kvRE = regexp.MustCompile(`(?im)\b(` + secretName + `)(\\?["'\]]?\s*=>?\s*)(` + escQuoted + `|(?:` +
		quoted + `)[^\s&,;"'\])}]*|[^\s&,;"'\])}]+)`)
	// kvNameRE finds the name and separator (its quote, double or single,
	// may be escaped, as in JSON inside a JSON string); kvLine reads the
	// value, a quoted one with kvQuotedRE, one in escaped double quotes with
	// kvEscQuotedRE, any other to the end of the line.
	kvNameRE   = regexp.MustCompile(`(?i)\b(` + secretName + `)\\?["']?\s*:\s*`)
	kvQuotedRE = regexp.MustCompile(`(?m)\A(?:` + quoted + `)[^\s&,;"'\])}]*`)
	// kvEscQuotedRE is a JSON string inside a JSON string: \"...\", where
	// the inner string's own escapes are doubled (\\\" is a quote in it,
	// \\\\ a backslash).
	kvEscQuotedRE = regexp.MustCompile(`\A\\"(?:[^\\\r\n]|\\\\\\\\|\\\\\\"|\\\\[^\\"\r\n]|\\[^\\"\r\n])*\\"`)
	// A PEM private key (PRIVATE KEY, RSA, EC, OPENSSH, ENCRYPTED and the
	// rest), from its BEGIN line to its END line, or to the end of the text
	// when it was cut short. Its lines may be real or JSON-escaped.
	pemRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`)
	// A run of 40 or more base64 characters, standard or URL-safe ("-" and
	// "_"); looksLikeKey decides, piece by piece. A run never starts with
	// "/", so an absolute path keeps its first "/" and reads as a path again
	// on a second pass (absPathName).
	b64RE = regexp.MustCompile(`[A-Za-z0-9+_-][A-Za-z0-9+/_-]{39,}={0,2}`)
	// bareHeadRE finds the start of user:password@host written without a
	// scheme ("connect admin:Hunter2@pve.example.com failed"): the
	// character in front, the user name, its ":" and the password's first
	// character (two when it starts with "/" or "\"). The user name may
	// hold "@", "!" and "$" (a Proxmox user, root@pam; a mail address; a
	// machine account, host$) and starts a word that is not part of a
	// path, an address or a URL (the character before it is none of
	// letters, digits, "_", ".", "-", "/", ":" and "@"), or comes right
	// after such a word's "//" (an SMB path, //user:password@host/share),
	// so "host:port" and a URL's own parts are not read as one. The
	// password does not start with "//" or "\/" (a URL's "//", also
	// JSON-escaped); noBareUserinfo finds the "@" that ends it.
	// bareHeadInRE is the same for a search that starts after the start of
	// the text.
	bareHeadRE   = regexp.MustCompile(`(^(?://)?|[^\w./:@-](?://)?)([\w.@!$-]+):(?:[^\s@/\\]|[/\\][^\s@/])`)
	bareHeadInRE = regexp.MustCompile(`([^\w./:@-](?://)?)([\w.@!$-]+):(?:[^\s@/\\]|[/\\][^\s@/])`)
)

// authScheme is a scheme word that stays in front of a masked
// Authorization value.
const authScheme = `(?:bearer|basic|token|apikey|api-key|digest|negotiate|ntlm|mediabrowser|key)[ \t]+`

// secretName is a setting or field name that holds a secret: it ends in one
// of these words, with any prefix (x_passphrase, ssh_private, wpa-psk), or
// it is pwd, pw, sig or signature as a whole name, alone or after "_" or
// "-" (db_pwd, X-Amz-Signature; "." ends a word anyway), so signal, design,
// pwdx and swap stay.
const secretName = `(?:[\w-]*?(?:key|token|password|passwd|passphrase|pass|psk|private|secret|cookie|auth|sid|session[_-]?id|credentials?)|(?:[\w-]*?[_-])?(?:pwd|pw|signature|sig))`

// Text returns s with secrets removed. Control characters are not touched;
// callers that print to a terminal must still replace them.
//
// One pass can leave what a second would mask: a mask can change how a
// rule reads its neighbours (a hex tail glued to a key, a key's "=" padding
// in front of a path that holds a secret-named value). So Text applies its
// pass until the text stops changing, at most maxRounds times, and
// Text(Text(s)) == Text(s). A text with nothing to mask costs one pass, one
// with secrets usually two. On 600,000 generated lines (two seeds of
// 300,000, TestTextIsStableOnGeneratedLines) 3,056 needed a third pass and
// one a fourth (3,007 and one before round 5's rules); most third passes
// start from a hex run glued to a word, which the hex rule, last in a
// pass, masks, so what it diluted or hid is judged on the next pass (99
// needed a third before hex glued to a word was masked, in round 4).
// Chains that need four passes exist (TestDeepestKnownChainsSettle: a hex
// number, glued by "-", "_" or letters, that dilutes a key, the key's "="
// padding in front of a path, then a secret-named value), and one that
// needs five (a review's search of round 4's rules: glued hex, a key, then
// user info without a scheme that a "]" in front lets the rule see, then a
// secret-named value after a path that the mask broke). The round-5
// review found texts that needed six and seven passes, and longer ones
// that were withheld: a header's mask ("Authorization:***" before a quote)
// that the user-info rule took for a password, one quote a pass. This
// package's own masks are no user info now (ownMask), and those texts
// settle in two (TestOwnMaskIsNoPassword); none that needs six is known.
// A text that still changes after maxRounds passes is withheld whole
// (unsettled), since a later pass would have masked more.
func Text(s string) string {
	out, _, _ := settle(s, pass)
	return out
}

// maxRounds bounds Text's passes; each pass is linear in the text. It
// leaves two passes over the deepest chain known (five).
const maxRounds = 7

// unsettled stands for a text that did not settle: a later pass would have
// masked more of it, so none of it is shown. pass leaves it as it is.
const unsettled = "[text withheld: its redaction did not settle]"

// settle applies step until the text stops changing and says how many
// passes that took, the last one included. When the text still changes
// after maxRounds passes, it returns unsettled and false.
func settle(s string, step func(string) string) (string, int, bool) {
	for round := 1; round <= maxRounds; round++ {
		next := step(s)
		if next == s {
			return s, round, true
		}
		s = next
	}
	return unsettled, maxRounds, false
}

// pass is one round of every rule.
//
// Named secrets are masked before URLs are cleaned: masking can remove a
// character that ends a URL ("key=<x"), and the URL must then be judged on
// what is left, the same way a second pass would.
func pass(s string) string {
	s = pemRE.ReplaceAllString(s, "[private key]")
	s = bearerRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := bearerRE.FindStringSubmatch(m)
		// "Basic authentication failed" is a sentence, not a credential: a
		// Basic credential is base64, so it mixes cases or has digits,
		// "+", "/" or "=".
		if strings.EqualFold(sub[1], "basic") && !base64ish(sub[2]) {
			return m
		}
		return sub[1] + " ***"
	})
	s = maskAuth(s)
	s = cookieRE.ReplaceAllString(s, "$1***")
	s = kvRE.ReplaceAllString(s, "$1$2***")
	s = kvLine(s)
	s = noBrokenUserinfo(s)
	s = noBareUserinfo(s)
	s = urlRE.ReplaceAllStringFunc(s, cleanURL)
	s = b64RE.ReplaceAllStringFunc(s, func(m string) string {
		if looksLikeKey(m) {
			return "[base64]"
		}
		return m
	})
	s = hexRuns(s)
	return s
}

// hexRuns replaces runs of 24 or more hex digits (either case) with
// "[hex]": every run that stands alone as a word, and a run glued to a word
// by "_" or a letter ("sonarr_<hex>", "<hex>_backup", "apikey<hex>") when
// it holds a digit and a letter a-f, as a key or a hash does. A glued run
// of digits only (a number) or of letters only (a word) stays.
func hexRuns(s string) string {
	locs := hexRunRE.FindAllStringIndex(s, -1)
	if locs == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, l := range locs {
		i, j := l[0], l[1]
		glued := (i > 0 && wordByte(s[i-1])) || (j < len(s) && wordByte(s[j]))
		if glued && !(strings.ContainsAny(s[i:j], "0123456789") && strings.ContainsAny(s[i:j], "abcdefABCDEF")) {
			continue
		}
		b.WriteString(s[last:i])
		b.WriteString("[hex]")
		last = j
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// maskAuth replaces each Authorization value authRE finds with "***": the
// value group of the single-quoted branch (4) or of the other (7).
func maskAuth(s string) string {
	locs := authRE.FindAllStringSubmatchIndex(s, -1)
	if locs == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, l := range locs {
		v := 4
		if l[2*v] < 0 {
			v = 7
		}
		b.WriteString(s[last:l[2*v]])
		b.WriteString("***")
		last = l[2*v+1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// wordByte reports whether c is a letter, a digit or "_", as \b reads them.
func wordByte(c byte) bool { return c == '_' || charClass(c) < 3 }

// space reports whether c is white space as \s reads it.
func space(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r' }

// noBrokenUserinfo fails safe on user info a URL's match cannot hold. The
// match (urlRE) ends at a space, a quote, "<", ">" or "]", so in
// "https://admin:Hunt]er2@pve.example.com/" it is "https://admin:Hunt",
// with no "@". A URL whose authority is then "user:x", x not a port (and
// the authority not an IP address), with no "@" in its match, is masked
// from after its scheme through the first "@" that follows on the same
// line, inside the same quoted string when a quote comes right before the
// URL, or before a "<" or "[" right before it (Go's url.Error quotes the
// URL, with its quotes escaped); with no such "@", through the end of its
// match. So is a URL whose match ends right after the ":" of "user:" (a
// password that starts with one of those characters:
// "https://admin:]x@host"; an escaped quote, as Go writes one, counts as
// the character, however many backslashes escape it). A URL whose match
// ends in "user:digits", right before "]", a quote, "<" or ">" (a password
// of digits and then one of them, "https://admin:2024]x@host"), is masked
// so only when an "@" that a host follows comes before the next white
// space, and, in a quoted URL, before its closing quote; otherwise it is a
// host and a port ("<http://h.example.com:8080>", also as a JSON string
// before a later "root@pam" or "x@1.2.3"). URLs written with no space between them
// are judged one at a time, as in noUserinfo. Each character after a match
// is read at most once for its "@", line end, quote and white space, so
// this is linear in s.
func noBrokenUserinfo(s string) string {
	ms := urlRE.FindAllStringIndex(s, -1)
	if ms == nil {
		return s
	}
	var b strings.Builder
	last, changed := 0, false
	at, eol, dq, sq, ws := -1, -1, -1, -1, -1 // the next '@', line end, '"', '\'' and white space found so far
	for _, m := range ms {
		starts := schemeRE.FindAllStringIndex(s[m[0]:m[1]], -1)
		for k, st := range starts {
			start, head, end := m[0]+st[0], m[0]+st[1], m[1]
			if k+1 < len(starts) {
				end = m[0] + starts[k+1][0]
			}
			if start < last || !strings.HasSuffix(s[start:head], "/") {
				continue
			}
			kind := authority(s[head:end])
			if kind == hostAuth || kind != brokenAuth && end < m[1] {
				continue
			}
			stop := nextFrom(s, &eol, end, func(i int) bool { return s[i] == '\n' || s[i] == '\r' })
			switch quoteBefore(s, start) {
			case '"':
				stop = min(stop, nextFrom(s, &dq, end, func(i int) bool { return unescaped(s, i, '"') }))
			case '\'':
				stop = min(stop, nextFrom(s, &sq, end, func(i int) bool { return unescaped(s, i, '\'') }))
			}
			a := nextFrom(s, &at, end, func(i int) bool { return s[i] == '@' })
			if kind == portAuth {
				// "user:digits" is a host and a port unless "]", a quote,
				// "<" or ">" comes right after it and an "@" that a host
				// follows (hostAfter: not a version) comes before the
				// next white space and the closing quote. A '"' escaped
				// like the one in front of the URL (JSON inside a JSON
				// string) is that closing quote.
				if end == len(s) || strings.IndexByte(`]"'<>`, s[end]) < 0 || closesEscaped(s, start, end) ||
					a >= stop || a >= nextFrom(s, &ws, end, func(i int) bool { return space(s[i]) }) || !hostAfter(s[a+1:]) {
					continue
				}
			}
			if a < stop {
				end = a
			}
			b.WriteString(s[last:head])
			b.WriteString("***")
			last, changed = end, true
		}
	}
	if !changed {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// closesEscaped reports whether s[end] is a '"' escaped by as many
// backslashes as an escaped '"' right in front of the URL that starts at
// s[start]: the URL's own closing quote, in JSON inside a JSON string. A
// quote escaped by more (\\\" after \") is a character of the string.
func closesEscaped(s string, start, end int) bool {
	if s[end] != '"' || start < 1 || s[start-1] != '"' {
		return false
	}
	open := backslashesBefore(s, start-1)
	return open%2 == 1 && backslashesBefore(s, end) == open
}

// backslashesBefore counts the backslashes right before s[i].
func backslashesBefore(s string, i int) int {
	n := 0
	for k := i - 1; k >= 0 && s[k] == '\\'; k-- {
		n++
	}
	return n
}

// quoteBefore returns the quote right in front of the URL that starts at
// s[start], or in front of a "<" or "[" right in front of it (a URL in
// angle or square brackets inside a JSON string), or 0.
func quoteBefore(s string, start int) byte {
	i := start - 1
	if i >= 0 && (s[i] == '<' || s[i] == '[') {
		i--
	}
	if i >= 0 && (s[i] == '"' || s[i] == '\'') {
		return s[i]
	}
	return 0
}

// What authority finds in a URL's authority.
const (
	hostAuth   = iota // a host, a host and a port, a list of them: not user info
	brokenAuth        // "user:x", x not a port: user info that broke off
	openAuth          // "user:", the match ending right after its ":"
	portAuth          // "user:digits", the match ending right after the digits
)

// authority reads rest, a URL after its scheme up to the end of its match
// (or the next URL's scheme). With an "@" in it, or a host and port
// (hostPort), it is hostAuth. "user:x", x not a port, is brokenAuth. The
// match ends at a space, so the authority may end in the message's
// punctuation ("http://h:8989: refused", "(http://h:8989)"), which does not
// count; and it may be a list of hosts with their ports, cut at ","
// ("postgresql://db1:5432,db2:5432/atlas"). When the authority runs to the
// end of rest (or to backslashes that end it, which escape the quote after
// the match: one in JSON, three in JSON inside a JSON string), its last
// item "user:" is openAuth and "user:digits" portAuth; noBrokenUserinfo
// decides those by what follows the match.
func authority(rest string) int {
	if strings.IndexByte(rest, '@') >= 0 {
		return hostAuth
	}
	end := strings.IndexAny(rest, `/?#\`)
	whole := end < 0 || strings.Trim(rest[end:], `\`) == ""
	if end < 0 {
		end = len(rest)
	}
	for item := range strings.SplitSeq(rest[:end], ",") {
		if !hostPort(item) && !hostPort(strings.TrimRight(item, ".,;!)")) && !hostPort(strings.TrimRight(item, ".,:;!)")) {
			return brokenAuth
		}
	}
	if !whole {
		return hostAuth
	}
	item := rest[strings.LastIndexByte(rest[:end], ',')+1 : end]
	c := strings.IndexByte(item, ':')
	switch {
	case c < 0 || strings.HasPrefix(item, "["):
		return hostAuth
	case c == len(item)-1:
		return openAuth
	case digits(item[c+1:]):
		return portAuth
	}
	return hostAuth
}

// hostPort reports whether auth is a host, a host and a port (digits), an
// IPv6 address in brackets with or without a port, or an IP address written
// without brackets. A port may also be one of this package's masks: a port
// glued to a path that looked like a key is masked with it
// ("host:[base64]..."), and the host must still read as a host on the next
// pass.
func hostPort(auth string) bool {
	c := strings.IndexByte(auth, ':')
	if c < 0 || strings.HasPrefix(auth, "[") || digits(auth[c+1:]) {
		return true
	}
	switch auth[c+1:] {
	case "[base64", "[hex", "[key", "[private":
		return true
	}
	_, err := netip.ParseAddr(auth)
	return err == nil
}

// nextFrom returns the first index at or after from where ok holds, or
// len(s). *memo is the answer to an earlier call; while it is still at or
// after from it is the answer again, so calls with a from that never goes
// back read each character once.
func nextFrom(s string, memo *int, from int, ok func(int) bool) int {
	if *memo >= from {
		return *memo
	}
	i := from
	for i < len(s) && !ok(i) {
		i++
	}
	*memo = i
	return i
}

// unescaped reports whether s[i] is q and not escaped: an even number of
// backslashes come right before it.
func unescaped(s string, i int, q byte) bool {
	if s[i] != q {
		return false
	}
	n := 0
	for k := i - 1; k >= 0 && s[k] == '\\'; k-- {
		n++
	}
	return n%2 == 0
}

// noBareUserinfo masks the password of user:password@host written without
// a scheme to "user:***@host". What follows the "@" is kept. bareHeadRE
// finds where one starts; its password runs to the last "@" in its run of
// text without white space that a host follows (hostAfter: a host name,
// an IP address or "[", not a digest, a port or a version). Shapes that are
// not user info stay (notUserinfo), and the search goes on right after
// such a shape's ":", so a user:password@host later in the same run (in
// compact JSON, say) is still judged. A user name that starts a JSON
// string value (jsonValue) has its password end inside that string, which
// a JSON-encoded password never leaves: so a timestamp, a Windows path or
// "vm:100" in one field and an e-mail address in a later one are not user
// info. This package's own masks are no user info either (ownMask), so
// masking never feeds itself. Each run and each JSON string is read once
// for its "@"s, and each search starts after the last one's ":", string or
// run, so this is linear in s.
func noBareUserinfo(s string) string {
	if strings.IndexByte(s, '@') < 0 {
		return s
	}
	var b strings.Builder
	last, changed := 0, false
	runEnd, at, slash := -1, -1, -1 // the run read so far, its last "@" before a host, and the next "/"
	dq, strEnd, strAt := -1, -1, -1 // the next unescaped '"', and a JSON string's end and last "@" before a host
	for pos := 0; pos < len(s); {
		re := bareHeadInRE
		if pos == 0 {
			re = bareHeadRE
		}
		l := re.FindStringSubmatchIndex(s[pos:])
		if l == nil {
			break
		}
		user, pw, head := pos+l[4], pos+l[5]+1, pos+l[1] // the user name, the password, the end of its first character
		if pw > runEnd {
			runEnd, at = runAt(s, pw)
		}
		a, next := at, runEnd // the "@" that ends the password, and where the search goes on after a mask
		inString := jsonValue(s, user)
		if inString {
			if c := min(nextFrom(s, &dq, pw, func(i int) bool { return unescaped(s, i, '"') }), runEnd); c != strEnd {
				strEnd, strAt = c, lastHostAt(s, pw, c)
			}
			a, next = strAt, strEnd
		}
		switch {
		case a < head && !inString:
			// No "@" ends user info after this start, nor after any later
			// start in the same run.
			pos = runEnd
		case a < head, ownMask(s, user, pw), notUserinfo(s, user, pw, a, &slash):
			pos = pw
		default:
			b.WriteString(s[last:pw])
			b.WriteString("***")
			last, changed = a, true
			pos = next // a is the last "@" before a host in the run, or the string
		}
	}
	if !changed {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// runAt returns the end of the run of s without white space that holds
// s[from], and the last "@" in it, from s[from] on, that a host follows
// (hostAfter), or -1. Each "@" reads only the word after it, up to the
// next "@" at most.
func runAt(s string, from int) (end, at int) {
	at = -1
	for end = from; end < len(s) && !space(s[end]); end++ {
		if s[end] == '@' && end+1 < len(s) && (wordByte(s[end+1]) || s[end+1] == '[') && hostAfter(s[end+1:]) {
			at = end
		}
	}
	return end, at
}

// lastHostAt returns the last "@" in s[from:to] that a host follows
// (hostAfter), or -1.
func lastHostAt(s string, from, to int) int {
	for i := to - 1; i >= from; i-- {
		if s[i] == '@' && i+1 < len(s) && (wordByte(s[i+1]) || s[i+1] == '[') && hostAfter(s[i+1:]) {
			return i
		}
	}
	return -1
}

// jsonValue reports whether the user name at s[user] starts a JSON string
// value: an unescaped '"' comes right before it (or before the "//" in
// front of it), and before that quote, past blanks, a ":", "[" or ",".
func jsonValue(s string, user int) bool {
	q := user - 1
	if q >= 2 && s[q] == '/' && s[q-1] == '/' {
		q -= 2
	}
	if q < 1 || !unescaped(s, q, '"') {
		return false
	}
	for k := q - 1; k >= 0; k-- {
		switch s[k] {
		case ' ', '\t':
			continue
		case ':', '[', ',':
			return true
		}
		return false
	}
	return false
}

// ownMask reports whether what noBareUserinfo found is this package's own
// mask: a password that is "***" followed by a quote, escaped or not (the
// end of a masked header value: maskAuth, cookieRE), or a "user name" that
// starts with the "@" right after "***" (the host of user info masked
// before, "https://***@db.example.com:5432").
func ownMask(s string, user, pw int) bool {
	return strings.HasPrefix(s[pw:], "***") && pw+3 < len(s) && strings.IndexByte(`"'\`, s[pw+3]) >= 0 ||
		user >= 3 && s[user] == '@' && s[user-3:user] == "***"
}

// hostAfter reports whether after, what follows an "@", starts with a host
// and not with something else that has its place:
//   - an image digest, "nginx:1.25@sha256:..." (digest);
//   - a port or a version: "192.0.2.5:6379@16379" (a Redis cluster node),
//     "pkg:npm/lodash@4.17.21", "name:x@4.17.21": digits, or digits and
//     dots, that are no IP address and end a word.
//
// A host written as an IP address is a host.
func hostAfter(after string) bool {
	if digest(after) {
		return false
	}
	word := after[:len(after)-len(strings.TrimLeft(after, "0123456789."))]
	ip := after[:len(after)-len(strings.TrimLeft(after, "0123456789abcdefABCDEF.:"))]
	for _, a := range []string{word, ip, strings.TrimRight(ip, ".:")} {
		if _, err := netip.ParseAddr(a); err == nil {
			return true
		}
	}
	return word == "" || len(word) < len(after) && wordByte(after[len(word)])
}

// notUserinfo reports whether s[user:pw-1], ":", s[pw:at], "@", which
// noBareUserinfo read as user info, is something else that has its shape:
//   - a Proxmox task ID, "UPID:node:pid:...:root@pam:", or a package URL,
//     "pkg:npm/lodash@4.17.21", by their prefixes;
//   - a path after a host, "nas.example.com:/volume1/@eaDir": the password
//     starts with "/" or "\" and holds another "/" (*slash, the next "/"
//     found so far, is shared by the calls, whose pw never goes back);
//   - an IP address and a port of digits only, then anything.
func notUserinfo(s string, user, pw, at int, slash *int) bool {
	name := s[user : pw-1]
	if name == "UPID" || name == "pkg" {
		return true
	}
	if (s[pw] == '/' || s[pw] == '\\') && nextFrom(s, slash, pw+1, func(i int) bool { return s[i] == '/' }) < at {
		return true
	}
	_, err := netip.ParseAddr(name)
	return err == nil && digits(s[pw:at])
}

// digest reports whether s starts with a content digest's algorithm, as
// in an image reference's "@sha256:".
func digest(s string) bool {
	for _, p := range []string{"sha256:", "sha384:", "sha512:"} {
		if len(s) >= len(p) && strings.EqualFold(s[:len(p)], p) {
			return true
		}
	}
	return false
}

// kvLine masks each secret-named "name: value": an unquoted value to the
// end of the line, a quoted one whole (anything glued to it goes with it),
// as "***" in its own quotes, so a second pass reads the result the same
// way; one in JSON-escaped quotes (\"...\") as \"***\". A name that ends a file name in an absolute path is not a field: in
// "open /etc/atlas/tls/tls.key: permission denied" the reason stays, and the
// rest of the line is still read for pairs. It runs in time linear in the
// text: each value is read once, and the path test looks back only to the
// last separator seen.
func kvLine(s string) string {
	var b strings.Builder
	pos, scanned, tok := 0, 0, 0 // s[tok:] starts the word that holds s[scanned]
	for pos < len(s) {
		loc := kvNameRE.FindStringSubmatchIndex(s[pos:])
		if loc == nil {
			break
		}
		name, nameEnd, sepEnd := pos+loc[2], pos+loc[3], pos+loc[1]
		for ; scanned < name; scanned++ {
			if strings.IndexByte(pathStops, s[scanned]) >= 0 {
				tok = scanned + 1
			}
		}
		b.WriteString(s[pos:sepEnd])
		pos = sepEnd
		if sepEnd == len(s) || absPathName(s[tok:name]) || proseName(s, name, nameEnd) {
			continue
		}
		if q := s[sepEnd]; q == '"' || q == '\'' {
			if v := kvQuotedRE.FindString(s[sepEnd:]); v != "" { // always, as the quote starts it
				pos += len(v)
				b.WriteString(string(q) + "***" + string(q))
				continue
			}
		}
		if strings.HasPrefix(s[sepEnd:], `\"`) {
			if v := kvEscQuotedRE.FindString(s[sepEnd:]); v != "" {
				pos += len(v)
				b.WriteString(`\"***\"`)
				continue
			}
		}
		if i := strings.IndexAny(s[sepEnd:], "\r\n"); i >= 0 {
			pos += i
		} else {
			pos = len(s)
		}
		b.WriteString("***")
	}
	b.WriteString(s[pos:])
	return b.String()
}

// proseName reports whether the "name:" at s[name:nameEnd] is prose rather
// than a field: a bare "signature" or "sig" that starts the text or comes
// right after a space, with its ":" right after it and a space right after
// that. Go's own "x509: cannot verify signature: insecure algorithm ..."
// and "bad sig: length mismatch" keep their reason; a prefixed name
// ("X-Amz-Signature:", "request.signature:"), a quoted one (JSON's
// "sig":), Go's %+v field ("{... Sig:V ...}") and every "=" form are still
// masked.
func proseName(s string, name, nameEnd int) bool {
	n := s[name:nameEnd]
	return (strings.EqualFold(n, "signature") || strings.EqualFold(n, "sig")) &&
		(name == 0 || s[name-1] == ' ') && nameEnd+1 < len(s) && s[nameEnd] == ':' && s[nameEnd+1] == ' '
}

// pathStops end the word before a name, for absPathName. "[" is not one:
// the masks this package writes ("[base64]", "[hex]") start with it, and a
// path must read the same on a second pass.
const pathStops = " \t\r\n\"'(<{,="

// absPathName reports whether a name that comes right after before (the
// word in front of it, back to a space, quote, bracket, comma or "=") ends a
// file name in an absolute path: the word ends in "/" or "." and starts with
// "/", "~/", "./", "../" or a JSON-escaped "\/".
func absPathName(before string) bool {
	if before == "" || (before[len(before)-1] != '/' && before[len(before)-1] != '.') {
		return false
	}
	for _, p := range []string{"/", "~/", "./", "../", `\/`} {
		if strings.HasPrefix(before, p) {
			return true
		}
	}
	return false
}

// looksLikeKey judges a run of 40 or more base64 characters (b64RE). A key
// is written in one alphabet, standard ("+" and "/") or URL-safe ("-" and
// "_"), never both, so the run is judged in pieces: each stretch without
// "-" and "_" (standardKey), and each stretch without "+" and "/"
// (urlSafeKey), of 40 characters or more. The run is a key when one piece
// is, and then it is masked whole.
//
// A piece is judged by one measure (random): it mixes upper case, lower
// case and digits, and at least 45 in 100 neighbouring letters and digits
// differ in class, as in random text (about 64) and not in names. "-", "_",
// "/" and "+" separate words, and a pair across them is not counted, so
// snake_case and kebab-case names and release names stay. Paths stay: a
// piece with "/" is a key only when a part between slashes, 16 characters
// or more, looks random. Plain words (plainWord) are left out at either end
// of a URL-safe piece, and three or more of them keep a standard piece with
// "+" from being a key by that sign alone.
//
// It is a heuristic. Measured with TestRandomKeysAreMostlyMasked's fixed
// seed (5000 keys a case), these slip through, in 100: standard base64 of
// 32 bytes 1.68 (most of them keys with "/" and no "+"), unpadded 1.62, of
// 48 bytes 0.20; URL-safe of 32 bytes 1.36, unpadded 1.18, of 48 bytes
// 0.30; a URL-safe key glued by "-" or "_", after or before it, to a
// SHA-256 hex digest 0.28 and 0.32, to 32 zeros 1.24 and 1.22, to long
// words 1.28 and 1.56, to a CamelCase name 1.54 and 1.08; after it, to a
// word with a date 1.48, with a version 1.26, to a hex number of zeros
// glued by "_" 1.16. These are keys alone between spaces. At the
// 40-character floor (standard base64 of 30 bytes) 3.84 slip through, a
// standard key of 32 bytes after "/etc/atlas/" 2.30, and at the end of a
// URL path 4.40: fewer of its parts are long enough to judge, and the
// plain words in front count toward the three that keep a "+" from
// deciding. A key under 40 characters is not judged by shape. Secrets
// Atlas holds are also masked by their exact value where they are logged
// (cmd/atlas).
func looksLikeKey(run string) bool {
	r := strings.TrimRight(run, "=")
	return anyPiece(r, "-_", standardKey) || anyPiece(r, "+/", urlSafeKey)
}

// anyPiece reports whether key holds for a piece of r of 40 characters or
// more, the pieces being cut at any of the bytes in cut.
func anyPiece(r, cut string, key func(string) bool) bool {
	start := 0
	for i := 0; i <= len(r); i++ {
		if i < len(r) && strings.IndexByte(cut, r[i]) < 0 {
			continue
		}
		if i-start >= 40 && key(r[start:i]) {
			return true
		}
		start = i + 1
	}
	return false
}

// standardKey judges a piece in the standard alphabet. One that mixes upper
// case, lower case and digits and has "+" in it is a key, unless it holds
// three or more plain words of 3 characters or more between "/" and "+"
// (a path or a name with "+" between its words); then it is judged like
// one without "+". One without "/" is a key when it looks random, so a long
// CamelCase name stays. One with "/" may be a path: it is a key only when a
// part between slashes, 16 characters or more, looks random. That keeps a
// test's temporary folder and a data folder with a random-looking name
// under 16 characters.
func standardKey(p string) bool {
	switch {
	case mixed(p) && strings.Contains(p, "+") && plainWords(p) < 3:
		return true
	case !strings.Contains(p, "/"):
		return random(p)
	}
	for part := range strings.SplitSeq(p, "/") {
		if len(part) >= 16 && random(part) {
			return true
		}
	}
	return false
}

// urlSafeKey judges a piece in the URL-safe alphabet, where "-" and "_"
// separate words. Plain words at either end (zeros, numbers, words, a word
// with a date or a version, a CamelCase name, a hex number that seldom
// changes class) are left out, so a key glued to them is judged on its
// own; a hex digest that changes class often stays, but then does not hide
// a key either. What is left, 16 characters or more, is a key when it looks
// random.
func urlSafeKey(p string) bool {
	core := trimPlainWords(p)
	return len(core) >= 16 && random(core)
}

// trimPlainWords returns p from its first word that is not plain to its
// last one ("" when there is none), words being cut at "-" and "_".
func trimPlainWords(p string) string {
	first, last := -1, -1
	start := 0
	for i := 0; i <= len(p); i++ {
		if i < len(p) && p[i] != '-' && p[i] != '_' {
			continue
		}
		if !plainWord(p[start:i]) {
			if first < 0 {
				first = start
			}
			last = i
		}
		start = i + 1
	}
	if first < 0 {
		return ""
	}
	return p[first:last]
}

// plainWord reports whether w, letters and digits only, is plain: it has
// one class of upper case, lower case and digits, or fewer than 40 in 100
// of its neighbouring characters differ in class. Words, numbers, a word
// with a date or a version ("backup20241112", "configuration2024"),
// CamelCase names (about 25) and a hex number of zeros are plain; random
// base64 (about 62 in 100) and a SHA-256 hex digest (about 47) mostly are
// not. The bound is under random's 45, so a key that random would pass is
// never left out whole.
func plainWord(w string) bool {
	if classes(w) < 2 {
		return true
	}
	n := 0
	for i := 1; i < len(w); i++ {
		if charClass(w[i-1]) != charClass(w[i]) {
			n++
		}
	}
	return n*100 < 40*(len(w)-1)
}

// plainWords counts the plain words of 3 characters or more in a standard
// piece, words being cut at "/" and "+".
func plainWords(p string) int {
	n := 0
	for w := range strings.FieldsFuncSeq(p, func(r rune) bool { return r == '/' || r == '+' }) {
		if len(w) >= 3 && plainWord(w) {
			n++
		}
	}
	return n
}

// random reports whether s looks random: it mixes upper case, lower case
// and digits, and at least 45 in 100 of its neighbouring letters and
// digits differ in class. Any other character ("-", "_", "/", "+")
// separates words, and a pair across it is not counted. Random base64
// averages about 64.
func random(s string) bool {
	if !mixed(s) {
		return false
	}
	pairs, n := 0, 0
	for i := 1; i < len(s); i++ {
		a, b := charClass(s[i-1]), charClass(s[i])
		if a == 3 || b == 3 {
			continue
		}
		pairs++
		if a != b {
			n++
		}
	}
	return pairs > 0 && n*100 >= 45*pairs
}

// charClass is 0 for upper case, 1 for lower case, 2 for a digit, 3 for
// anything else.
func charClass(c byte) int {
	switch {
	case c >= 'A' && c <= 'Z':
		return 0
	case c >= 'a' && c <= 'z':
		return 1
	case c >= '0' && c <= '9':
		return 2
	}
	return 3
}

// mixed reports whether s has upper case, lower case and digits.
func mixed(s string) bool { return classes(s) == 3 }

// classes counts the classes of upper case, lower case and digits in s.
func classes(s string) int {
	var seen [4]bool
	for i := 0; i < len(s); i++ {
		seen[charClass(s[i])] = true
	}
	n := 0
	for _, b := range seen[:3] {
		if b {
			n++
		}
	}
	return n
}

func cleanURL(m string) string {
	// Sentence punctuation right after a URL ("...&limit=100: Connection
	// refused") and a closing parenthesis around it ("failed (https://...)")
	// belong to the message, not the URL. Parentheses in a query that goes
	// do not count, so a second pass reads the result the same way.
	m = noUserinfo(m)
	q := strings.IndexAny(m, "?#")
	if q < 0 {
		cut := len(m)
		opens, closes := strings.Count(m, "("), strings.Count(m, ")")
		for cut > 0 {
			last := m[cut-1]
			if last == ')' && closes > opens {
				closes--
			} else if !strings.ContainsRune(".,:;!", rune(last)) {
				break
			}
			cut--
		}
		return noPathKeys(m[:cut]) + m[cut:]
	}
	base := m[:q]
	closed := strings.Count(base, ")") >= strings.Count(base, "(")
	cut := len(m)
	for cut > q {
		last := m[cut-1]
		if !(last == ')' && closed) && !strings.ContainsRune(".,:;!", rune(last)) {
			break
		}
		cut--
	}
	return noPathKeys(base) + "?…" + m[cut:]
}

func base64ish(t string) bool {
	if len(t) < 8 {
		return false
	}
	if strings.ContainsAny(t, "0123456789+/=") {
		return true
	}
	rest := t[1:] // a capitalised word is not mixed case
	return strings.ToLower(rest) != rest && strings.ToUpper(rest) != rest
}

// noUserinfo replaces the user and password in scheme://user:pass@host,
// also in URLs written with no space after another
// ("http://a.example.com/x,http://user:pass@b.example.com/").
func noUserinfo(u string) string {
	starts := schemeRE.FindAllStringIndex(u, -1)
	if len(starts) <= 1 {
		return noUserinfoOne(u)
	}
	var b strings.Builder
	b.WriteString(noUserinfoOne(u[:starts[1][0]]))
	for i := 1; i < len(starts); i++ {
		end := len(u)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		b.WriteString(noUserinfoOne(u[starts[i][0]:end]))
	}
	return b.String()
}

// noUserinfoOne does it for one URL. A password may hold "/", "?" or "#"
// by mistake, so a "user:..." that is not "host:port" runs to the last "@";
// so does "user:" with an empty port before "/" or "\" (a password that
// starts with one, "https://admin:/x@host"). A "\" ends the authority only
// before "/" (JSON's "\/") or when only backslashes follow (they escape the
// quote after the match); one before anything else ("\u003c", as JSON
// writes "<", or a password's own "\") is part of it.
func noUserinfoOne(u string) string {
	i, n := strings.Index(u, "://"), 3
	if j := strings.Index(u, `:\/\/`); j >= 0 && (i < 0 || j < i) {
		i, n = j, 5
	}
	if i < 0 {
		return u
	}
	head, rest := u[:i+n], u[i+n:]
	end := authEnd(rest)
	if at := strings.LastIndexByte(rest[:end], '@'); at >= 0 {
		return head + "***@" + rest[at+1:]
	}
	auth := rest[:end]
	if c := strings.IndexByte(auth, ':'); c >= 0 && !strings.HasPrefix(auth, "[") && (c == len(auth)-1 || !digits(auth[c+1:])) {
		if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			return head + "***@" + rest[at+1:]
		}
	}
	return u
}

// authEnd returns where the authority ends in rest, a URL after its
// scheme: at the first "/", "?" or "#", or "\" before "/" or before only
// backslashes; or at the end.
func authEnd(rest string) int {
	tail := len(strings.TrimRight(rest, `\`)) // backslashes only from here
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '/', '?', '#':
			return i
		case '\\':
			if i >= tail || rest[i+1] == '/' {
				return i
			}
		}
	}
	return len(rest)
}

func digits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// noPathKeys replaces path parts of 20 or more letters and digits, mixing
// both: trackers put passkeys there. Words, numbers and release names (with
// dots) stay.
func noPathKeys(base string) string {
	parts := strings.Split(base, "/")
	if len(parts) < 4 {
		return base
	}
	for i := 3; i < len(parts); i++ { // after "scheme:", "" and the host
		p, esc := strings.CutSuffix(parts[i], `\`)
		if passkey(p) {
			parts[i] = "[key]"
			if esc {
				parts[i] += `\`
			}
		}
	}
	return strings.Join(parts, "/")
}

func passkey(p string) bool {
	if len(p) < 20 || hexRE.MatchString(p) { // long hex becomes [hex] later
		return false
	}
	letter, digit := false, false
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letter = true
		default:
			return false
		}
	}
	return letter && digit
}

// FirstLine returns the first line of s, trimmed, at most max bytes long
// (cut on a rune boundary). Exceptions carry long stack traces; only the
// first line is evidence.
func FirstLine(s string, max int) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8Start(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }
