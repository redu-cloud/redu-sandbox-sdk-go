package redu

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The audit log's hash chain, checked as redu's capability text for GET /v1/sandboxes/{id}/audit describes it
// (21 Nov 2026):
//
//   - seq counts 1, 2, 3 without gaps;
//   - h is the SHA-256, in lowercase hex, of the record without its h, serialized as Python's
//     json.dumps(record, sort_keys=True, separators=(",", ":")) writes it (keys sorted at every level, no
//     whitespace, ASCII only: \" and \\, \b \f \n \r \t, and every other character outside space to ~ as \uXXXX in
//     lowercase hex; floats as Python writes them), as UTF-8;
//   - prev is the h of the record before it, and 64 zeros for seq 1.
//
// A record is checked from its own bytes as redu answered them (AuditEvent.Raw), never from encoding/json's
// values: that would turn a lone surrogate into U+FFFD and lose how a number was written. So this file reads JSON
// itself, keeping each number as it was spelled and each string as its code points (a lone surrogate included),
// and writes the text Python would.

// AuditChainStart is 64 zeros: the prev of seq 1.
const AuditChainStart = "0000000000000000000000000000000000000000000000000000000000000000"

// What can break the chain (AuditChainProblem.Reason).
const (
	// AuditNotARecord: not a JSON object with a whole seq and a 64-hex h, or no Raw text to check.
	AuditNotARecord = "not_a_record"
	// AuditSeqGap: its seq is not the one after the record before it (1 at the start): one is missing, or out of
	// order.
	AuditSeqGap = "seq_gap"
	// AuditPrevMismatch: its prev is not the h of the record before it (64 zeros for seq 1).
	AuditPrevMismatch = "prev_mismatch"
	// AuditHashMismatch: its h is not the SHA-256 of its own text as the chain defines it: the record was changed.
	AuditHashMismatch = "hash_mismatch"
)

// AuditChainLink is a record's place in the chain: its seq and its h.
type AuditChainLink struct {
	Seq int64
	H   string
}

// AuditChainProblem is where a check stopped: the record's index in what was checked (0 for the first), its seq
// when it has one, and what was wrong.
type AuditChainProblem struct {
	Index   int
	Seq     *int64
	Reason  string
	Message string
}

// AuditChainOptions are the options of VerifyAuditChain. A nil *AuditChainOptions is the defaults.
type AuditChainOptions struct {
	// After is the record before the first one given: the Last of the check of the page before. nil: the first
	// record must be seq 1, whose prev is 64 zeros (read from Since 0 to check from the start).
	After *AuditChainLink
	// OwnHashesOnly is for records read with AuditLogOptions.Kinds: the records of other kinds are not answered,
	// so only each record's own h can be checked, never seq or prev.
	OwnHashesOnly bool
}

// AuditChainResult is what VerifyAuditChain found. Checked: whole records whose own h was computed again and
// matched. Withheld: records redu withheld, whose own h cannot be checked (their seq and prev were, unless
// OwnHashesOnly, and the next record's prev against their h). Last: the last record looked at, to pass as After
// when checking the next page. Problem: the first problem, where the check stopped, or nil.
type AuditChainResult struct {
	OK       bool
	Checked  int
	Withheld int
	Last     *AuditChainLink
	Problem  *AuditChainProblem
}

// VerifyAuditChain checks the hash chain of audit log events (as AuditLog and EachAuditEvent give them: each
// with its Raw text), stopping at the first problem. The chain has no key or signature: it shows a record changed
// or removed in the middle, not a log cut at its end or replaced as a whole.
func VerifyAuditChain(events []AuditEvent, opts *AuditChainOptions) AuditChainResult {
	var o AuditChainOptions
	if opts != nil {
		o = *opts
	}
	expectSeq, prevH := int64(1), AuditChainStart
	if o.After != nil {
		expectSeq, prevH = o.After.Seq+1, o.After.H
	}
	res := AuditChainResult{}
	fail := func(i int, seq *int64, reason, message string) AuditChainResult {
		res.Problem = &AuditChainProblem{Index: i, Seq: seq, Reason: reason, Message: message}
		return res
	}
	for i := range events {
		raw := events[i].Raw
		if len(raw) == 0 {
			return fail(i, nil, AuditNotARecord, "No record text: give the events as AuditLog or EachAuditEvent return them (with Raw).")
		}
		n, err := parseJSONText(raw)
		if err != nil {
			return fail(i, nil, AuditNotARecord, "Not a record's JSON text: "+err.Error())
		}
		if n.kind != jsonObject {
			return fail(i, nil, AuditNotARecord, "Not a record: a record is a JSON object.")
		}
		var seq *int64
		if v := n.field("seq"); v != nil && v.kind == jsonNumber && isDigits(v.text) {
			if s, err := strconv.ParseInt(v.text, 10, 64); err == nil {
				seq = &s
			}
		}
		h := ""
		if v := n.field("h"); v != nil && v.kind == jsonString && isHex64(v.runes) {
			h = string(v.runes)
		}
		withheld := false
		if v := n.field("withheld"); v != nil && v.kind == jsonString {
			withheld = true
		}
		if seq == nil || h == "" {
			if withheld {
				return fail(i, seq, AuditNotARecord, "A withheld record without its seq or h: the order cannot be checked across it.")
			}
			return fail(i, seq, AuditNotARecord, "Not a record: it has no whole seq or no 64-hex h.")
		}
		if !o.OwnHashesOnly {
			if *seq != expectSeq {
				if o.After == nil && i == 0 && *seq != 1 {
					return fail(i, seq, AuditSeqGap, fmt.Sprintf("The first record is seq %d, not 1: read from Since 0, or give After (the seq and h of the record before it).", *seq))
				}
				return fail(i, seq, AuditSeqGap, fmt.Sprintf("Expected seq %d, found %d: a record is missing or out of order.", expectSeq, *seq))
			}
			prev := n.field("prev")
			if prev == nil || prev.kind != jsonString || !slices.Equal(prev.runes, []rune(prevH)) {
				return fail(i, seq, AuditPrevMismatch, "Its prev is not the h of the record before it ("+prevH+").")
			}
		}
		if withheld {
			res.Withheld++
		} else {
			want := sha256Hex(n.canonical("h"))
			if want != h {
				return fail(i, seq, AuditHashMismatch, "Its h is "+h+", but its text hashes to "+want+": the record was changed.")
			}
			res.Checked++
		}
		res.Last = &AuditChainLink{Seq: *seq, H: h}
		prevH, expectSeq = h, *seq+1
	}
	res.OK = true
	return res
}

// AuditRecordHash is what a record's h should be, computed from its own text: AuditCanonical, then SHA-256 in
// lowercase hex.
func AuditRecordHash(raw []byte) (string, error) {
	c, err := AuditCanonical(raw)
	if err != nil {
		return "", err
	}
	return sha256Hex(c), nil
}

// AuditCanonical is the text a record's h covers: the record without its h, as Python's json.dumps(record,
// sort_keys=True, separators=(",", ":")) writes it.
func AuditCanonical(raw []byte) (string, error) {
	n, err := parseJSONText(raw)
	if err != nil {
		return "", fmt.Errorf("redu: not a record's JSON text: %w", err)
	}
	if n.kind != jsonObject {
		return "", errors.New("redu: not a record's JSON text: a record is a JSON object")
	}
	return n.canonical("h"), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHex64(r []rune) bool {
	if len(r) != 64 {
		return false
	}
	for _, c := range r {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// -- a JSON reader that keeps what Python's json would ---------------------------------------------------------------

type jsonKind int

const (
	jsonObject jsonKind = iota
	jsonArray
	jsonString
	jsonNumber
	jsonLiteral
)

// jsonNode is a JSON value as its text gave it: an object's members in their order (keys as code points), an
// array's items, a string's code points (a lone surrogate kept as itself), a number's own spelling, or a literal.
type jsonNode struct {
	kind  jsonKind
	keys  [][]rune
	items []*jsonNode
	runes []rune
	text  string
}

// field is an object's member by name; a key given twice keeps its last value, as Python's json.loads keeps it.
func (n *jsonNode) field(name string) *jsonNode {
	want := []rune(name)
	var found *jsonNode
	for i, k := range n.keys {
		if slices.Equal(k, want) {
			found = n.items[i]
		}
	}
	return found
}

func parseJSONText(b []byte) (*jsonNode, error) {
	r := &jsonReader{b: b}
	n, err := r.value(0)
	if err != nil {
		return nil, err
	}
	r.ws()
	if r.i != len(b) {
		return nil, fmt.Errorf("text after the value at %d", r.i)
	}
	return n, nil
}

type jsonReader struct {
	b []byte
	i int
}

func (r *jsonReader) ws() {
	for r.i < len(r.b) {
		switch r.b[r.i] {
		case ' ', '\t', '\n', '\r':
			r.i++
		default:
			return
		}
	}
}

func (r *jsonReader) value(depth int) (*jsonNode, error) {
	if depth > 512 {
		return nil, errors.New("nested too deeply")
	}
	r.ws()
	if r.i >= len(r.b) {
		return nil, errors.New("no JSON value at the end")
	}
	switch c := r.b[r.i]; {
	case c == '{':
		r.i++
		n := &jsonNode{kind: jsonObject}
		r.ws()
		if r.i < len(r.b) && r.b[r.i] == '}' {
			r.i++
			return n, nil
		}
		for {
			r.ws()
			if r.i >= len(r.b) || r.b[r.i] != '"' {
				return nil, fmt.Errorf("no key at %d", r.i)
			}
			k, err := r.str()
			if err != nil {
				return nil, err
			}
			r.ws()
			if r.i >= len(r.b) || r.b[r.i] != ':' {
				return nil, fmt.Errorf("no : at %d", r.i)
			}
			r.i++
			v, err := r.value(depth + 1)
			if err != nil {
				return nil, err
			}
			n.keys, n.items = append(n.keys, k), append(n.items, v)
			r.ws()
			if r.i >= len(r.b) {
				return nil, errors.New("an unterminated object")
			}
			r.i++
			switch r.b[r.i-1] {
			case '}':
				return n, nil
			case ',':
			default:
				return nil, fmt.Errorf("no , or } at %d", r.i-1)
			}
		}
	case c == '[':
		r.i++
		n := &jsonNode{kind: jsonArray}
		r.ws()
		if r.i < len(r.b) && r.b[r.i] == ']' {
			r.i++
			return n, nil
		}
		for {
			v, err := r.value(depth + 1)
			if err != nil {
				return nil, err
			}
			n.items = append(n.items, v)
			r.ws()
			if r.i >= len(r.b) {
				return nil, errors.New("an unterminated array")
			}
			r.i++
			switch r.b[r.i-1] {
			case ']':
				return n, nil
			case ',':
			default:
				return nil, fmt.Errorf("no , or ] at %d", r.i-1)
			}
		}
	case c == '"':
		s, err := r.str()
		if err != nil {
			return nil, err
		}
		return &jsonNode{kind: jsonString, runes: s}, nil
	case c == '-' || c >= '0' && c <= '9':
		return r.number()
	}
	for _, lit := range []string{"true", "false", "null"} {
		if strings.HasPrefix(string(r.b[r.i:min(len(r.b), r.i+len(lit))]), lit) {
			r.i += len(lit)
			return &jsonNode{kind: jsonLiteral, text: lit}, nil
		}
	}
	return nil, fmt.Errorf("no JSON value at %d", r.i)
}

// number reads -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)? and keeps its spelling.
func (r *jsonReader) number() (*jsonNode, error) {
	start := r.i
	digits := func() int {
		n := 0
		for r.i < len(r.b) && r.b[r.i] >= '0' && r.b[r.i] <= '9' {
			r.i++
			n++
		}
		return n
	}
	if r.b[r.i] == '-' {
		r.i++
	}
	if r.i < len(r.b) && r.b[r.i] == '0' {
		r.i++
	} else if digits() == 0 {
		return nil, fmt.Errorf("a bad number at %d", start)
	}
	if r.i < len(r.b) && r.b[r.i] == '.' {
		r.i++
		if digits() == 0 {
			return nil, fmt.Errorf("a bad number at %d", start)
		}
	}
	if r.i < len(r.b) && (r.b[r.i] == 'e' || r.b[r.i] == 'E') {
		r.i++
		if r.i < len(r.b) && (r.b[r.i] == '+' || r.b[r.i] == '-') {
			r.i++
		}
		if digits() == 0 {
			return nil, fmt.Errorf("a bad number at %d", start)
		}
	}
	return &jsonNode{kind: jsonNumber, text: string(r.b[start:r.i])}, nil
}

// str reads a string's code points. A \uXXXX high surrogate followed by a \uXXXX low one is one code point, as
// Python's json reads them; any other surrogate escape stays a lone surrogate.
func (r *jsonReader) str() ([]rune, error) {
	r.i++
	var out []rune
	for {
		if r.i >= len(r.b) {
			return nil, errors.New("an unterminated string")
		}
		c := r.b[r.i]
		switch {
		case c == '"':
			r.i++
			return out, nil
		case c < 0x20:
			return nil, fmt.Errorf("a control character in a string at %d", r.i)
		case c == '\\':
			if r.i+1 >= len(r.b) {
				return nil, errors.New("an unterminated escape")
			}
			e := r.b[r.i+1]
			r.i += 2
			switch e {
			case '"', '\\', '/':
				out = append(out, rune(e))
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				u, ok := r.hex4(r.i)
				if !ok {
					return nil, fmt.Errorf("a bad \\u escape at %d", r.i)
				}
				r.i += 4
				if u >= 0xd800 && u <= 0xdbff && r.i+6 <= len(r.b) && r.b[r.i] == '\\' && r.b[r.i+1] == 'u' {
					if lo, ok := r.hex4(r.i + 2); ok && lo >= 0xdc00 && lo <= 0xdfff {
						u = 0x10000 + (u-0xd800)<<10 + (lo - 0xdc00)
						r.i += 6
					}
				}
				out = append(out, u)
			default:
				return nil, fmt.Errorf("a bad escape at %d", r.i-1)
			}
		case c < utf8.RuneSelf:
			out = append(out, rune(c))
			r.i++
		default:
			u, size := utf8.DecodeRune(r.b[r.i:])
			if u == utf8.RuneError && size <= 1 {
				return nil, fmt.Errorf("text that is not UTF-8 at %d", r.i)
			}
			out = append(out, u)
			r.i += size
		}
	}
}

func (r *jsonReader) hex4(at int) (rune, bool) {
	if at+4 > len(r.b) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(r.b[at:at+4]), 16, 32)
	if err != nil {
		return 0, false
	}
	return rune(v), true
}

// -- the text Python writes ------------------------------------------------------------------------------------------

// canonical is json.dumps(value, sort_keys=True, separators=(",", ":")) with Python's ensure_ascii, the top-level
// member skip left out.
func (n *jsonNode) canonical(skip string) string {
	var sb strings.Builder
	n.write(&sb, []rune(skip))
	return sb.String()
}

func (n *jsonNode) write(sb *strings.Builder, skip []rune) {
	switch n.kind {
	case jsonObject:
		// a dict: a key given twice keeps its last value; keys in code point order, as Python sorts str
		var idx []int
		for i, k := range n.keys {
			if skip != nil && slices.Equal(k, skip) {
				continue
			}
			last := true
			for j := i + 1; j < len(n.keys); j++ {
				if slices.Equal(n.keys[j], k) {
					last = false
					break
				}
			}
			if last {
				idx = append(idx, i)
			}
		}
		sort.SliceStable(idx, func(a, b int) bool { return slices.Compare(n.keys[idx[a]], n.keys[idx[b]]) < 0 })
		sb.WriteByte('{')
		for j, i := range idx {
			if j > 0 {
				sb.WriteByte(',')
			}
			writePyString(sb, n.keys[i])
			sb.WriteByte(':')
			n.items[i].write(sb, nil)
		}
		sb.WriteByte('}')
	case jsonArray:
		sb.WriteByte('[')
		for j, v := range n.items {
			if j > 0 {
				sb.WriteByte(',')
			}
			v.write(sb, nil)
		}
		sb.WriteByte(']')
	case jsonString:
		writePyString(sb, n.runes)
	case jsonNumber:
		sb.WriteString(pyNumber(n.text))
	case jsonLiteral:
		sb.WriteString(n.text)
	}
}

// writePyString is Python's json.dumps of a string with ensure_ascii: an astral character as its surrogate pair,
// and every UTF-16 unit outside space to ~ as \uXXXX in lowercase hex, but for the short escapes.
func writePyString(sb *strings.Builder, s []rune) {
	sb.WriteByte('"')
	unit := func(u rune) {
		switch {
		case u == '"':
			sb.WriteString(`\"`)
		case u == '\\':
			sb.WriteString(`\\`)
		case u >= 0x20 && u <= 0x7e:
			sb.WriteByte(byte(u))
		case u == '\n':
			sb.WriteString(`\n`)
		case u == '\r':
			sb.WriteString(`\r`)
		case u == '\t':
			sb.WriteString(`\t`)
		case u == '\b':
			sb.WriteString(`\b`)
		case u == '\f':
			sb.WriteString(`\f`)
		default:
			fmt.Fprintf(sb, `\u%04x`, u)
		}
	}
	for _, c := range s {
		if c > 0xffff {
			hi, lo := utf16.EncodeRune(c)
			unit(hi)
			unit(lo)
			continue
		}
		unit(c)
	}
	sb.WriteByte('"')
}

// pyNumber is a number as Python's json reads and writes it: an int keeps its digits (-0 is 0), a float (a
// fraction or an exponent) is written by pyFloat.
func pyNumber(lex string) string {
	if !strings.ContainsAny(lex, ".eE") {
		if lex == "-0" {
			return "0"
		}
		return lex
	}
	f, err := strconv.ParseFloat(lex, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return lex
	}
	return pyFloat(f)
}

// pyFloat is Python's repr of a float (float_repr_style "short"): the shortest digits that give the double back,
// written plainly when its decimal point is -4 < decpt <= 16 (with ".0" when it has no fraction), else as
// d.ddde+XX (at least two exponent digits). json.dumps writes an infinity as Infinity.
func pyFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case f == 0:
		if math.Signbit(f) {
			return "-0.0"
		}
		return "0.0"
	}
	sign := ""
	if f < 0 {
		sign, f = "-", -f
	}
	mant, expText, _ := strings.Cut(strconv.FormatFloat(f, 'e', -1, 64), "e")
	exp, _ := strconv.Atoi(expText)
	digits := strings.TrimRight(strings.Replace(mant, ".", "", 1), "0")
	decpt := exp + 1
	if decpt > -4 && decpt <= 16 {
		switch {
		case decpt <= 0:
			return sign + "0." + strings.Repeat("0", -decpt) + digits
		case decpt >= len(digits):
			return sign + digits + strings.Repeat("0", decpt-len(digits)) + ".0"
		default:
			return sign + digits[:decpt] + "." + digits[decpt:]
		}
	}
	e := decpt - 1
	m := digits[:1]
	if len(digits) > 1 {
		m += "." + digits[1:]
	}
	es := "+"
	if e < 0 {
		es, e = "-", -e
	}
	return fmt.Sprintf("%s%se%s%02d", sign, m, es, e)
}
