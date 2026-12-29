package githttp

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/stephnangue/warden/logical"
)

// The body of a push (POST …/git-receive-pack) opens with a head of
// length-prefixed packets, and the pack follows:
//
//	[shallow <oid>]*
//	<old> <new> <ref>\0<capabilities>     the first update
//	<old> <new> <ref>                     the others
//	0000
//	[<push option>]* 0000                 only with the push-options capability
//	PACK…                                 absent when every update is a delete
//
// A signed push sends its updates in a certificate instead: push-cert and the
// capabilities, one certificate line per packet, then push-cert-end.
//
// The reader below accepts what git sends and refuses the rest. The host reads
// the same bytes again with git's own, more lenient code, so an accepted head
// must mean to the host exactly what it means here.

// MaxPushHeadSize is the largest push head Warden reads: about 8,000 ref updates.
const MaxPushHeadSize = 1 << 20

const (
	// pktHeaderSize is the size of a packet's length prefix, which counts itself.
	pktHeaderSize = 4

	// maxPktSize is the largest packet git writes (LARGE_PACKET_MAX).
	maxPktSize = 65520

	pktFlush = "0000"

	// maxPushOptions is the largest number of push options a push may carry. A
	// head could hold 200,000 of one letter.
	maxPushOptions = 1000

	// minUpdateSize is the size of the shortest update packet: two SHA-1 ids, a
	// space after each, and "refs/x".
	minUpdateSize = pktHeaderSize + 2*(40+1) + len("refs/x")
)

// CanonicalPushOption maps a push option to the name and value its host reads,
// so that a rule on one spelling covers them all. ok is false for an option the
// host would not recognise.
type CanonicalPushOption func(option string) (name, value string, ok bool)

// defaultPushOption is for a host that gives push options no meaning of its own.
func defaultPushOption(option string) (name, value string, ok bool) {
	name, value, _ = strings.Cut(option, "=")
	return name, value, true
}

// ParsePushHead reads the head of a push from r, and not one byte of the pack.
// It returns the bytes it read, for the caller to put back in front of r. A push
// with no update has no pack, so r must end where its head does.
//
// A head it can't accept, or one cut short, is reported in the descriptor's
// ParseErr. err is for any other failure of r, and the descriptor is then nil. A
// client that hangs up can look like either. It never reads more than limit
// bytes. A nil canonical takes an option's name as the text before its "=".
func ParsePushHead(r io.Reader, limit int, canonical CanonicalPushOption) (head []byte, push *logical.GitPushDescriptor, err error) {
	if canonical == nil {
		canonical = defaultPushOption
	}
	h := &headReader{r: r, limit: limit}
	push = &logical.GitPushDescriptor{}

	if err = h.parse(push, canonical); err == nil {
		return h.buf, push, nil
	}
	var parseErr *logical.GitPushParseError
	if errors.As(err, &parseErr) {
		return h.buf, &logical.GitPushDescriptor{ParseErr: parseErr}, nil
	}
	return h.buf, nil, err
}

func malformed(msg string) error {
	return &logical.GitPushParseError{Kind: logical.GitPushParseKindMalformed, Msg: msg}
}

// headReader reads packets from r into buf.
type headReader struct {
	r     io.Reader
	buf   []byte
	limit int
}

func (h *headReader) parse(push *logical.GitPushDescriptor, canonical CanonicalPushOption) error {
	packets, err := h.readSection()
	if err != nil {
		return err
	}
	// One string for the whole section: every ref and object id is a part of it.
	hasOptions, err := parseUpdates(string(h.buf), packets, push)
	if err != nil {
		return err
	}
	if len(push.Updates) == 0 {
		return h.atEnd()
	}
	if !hasOptions {
		return nil
	}

	start := len(h.buf)
	if packets, err = h.readSection(); err != nil {
		return err
	}
	return parsePushOptions(string(h.buf[start:]), packets, push, canonical)
}

// atEnd checks that nothing follows a push with no update. git sends nothing
// there, and a host might not stop reading where git does.
func (h *headReader) atEnd() error {
	have := len(h.buf)
	err := h.read(1)
	if len(h.buf) > have {
		return malformed("a push with no update has more after its head")
	}
	var parseErr *logical.GitPushParseError
	if errors.As(err, &parseErr) && parseErr.Kind == logical.GitPushParseKindMalformed {
		return nil // the end, where a byte was asked for
	}
	return err
}

// readSection reads packets up to and including the next flush, and returns how
// many came before it.
func (h *headReader) readSection() (packets int, err error) {
	for {
		start := len(h.buf)
		if err := h.read(pktHeaderSize); err != nil {
			return 0, err
		}
		size := pktSize(string(h.buf[start:]))
		switch {
		case size == 0:
			return packets, nil
		case size <= pktHeaderSize:
			// Not a length, a delimiter (0001, 0002), or an empty packet.
			return 0, malformed("a packet of the push head has an invalid length")
		case size > maxPktSize:
			return 0, malformed("a packet of the push head is too long")
		}
		if err := h.read(size - pktHeaderSize); err != nil {
			return 0, err
		}
		if bytes.HasPrefix(h.buf[start+pktHeaderSize:], []byte("ERR ")) {
			// git stops at one, wherever it is in the head.
			return 0, malformed("the push head has an error packet")
		}
		packets++
	}
}

// read appends exactly n bytes of r to buf.
func (h *headReader) read(n int) error {
	have := len(h.buf)
	need := have + n
	if need > h.limit {
		return &logical.GitPushParseError{Kind: logical.GitPushParseKindTooLarge, Msg: "the push head is too large"}
	}
	if need > cap(h.buf) {
		grown := make([]byte, have, min(max(512, 2*cap(h.buf), need), h.limit))
		copy(grown, h.buf)
		h.buf = grown
	}
	got, err := io.ReadFull(h.r, h.buf[have:need])
	h.buf = h.buf[:have+got]
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return malformed("the push ends inside its head")
	}
	return err
}

// pktSize decodes the length prefix of a packet: -1 when it is not four hex
// digits.
func pktSize(prefix string) int {
	size := 0
	for i := range pktHeaderSize {
		c := prefix[i]
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c -= 'a' - 10
		case c >= 'A' && c <= 'F':
			c -= 'A' - 10
		default:
			return -1
		}
		size = size<<4 | int(c)
	}
	return size
}

// nextPkt cuts the first packet from a section readSection has read. ok is false
// at the flush that ends it.
func nextPkt(section string) (payload, rest string, ok bool) {
	size := pktSize(section)
	if size == 0 {
		return "", "", false
	}
	return section[pktHeaderSize:size], section[size:], true
}

// The parts of a push certificate, in order.
type certPart int

const (
	certNone certPart = iota
	certHeader
	certUpdates
	certSignature
	certDone
)

// parseUpdates reads the updates of a push from its first section. hasOptions
// reports that a section of push options follows.
func parseUpdates(section string, packets int, push *logical.GitPushDescriptor) (hasOptions bool, err error) {
	// Not every packet of a certificate is an update, so its size bounds the room
	// for them too: a head of five-byte packets would reserve megabytes.
	if room := min(packets, len(section)/minUpdateSize); room > 0 {
		push.Updates = make([]logical.GitRefUpdate, 0, room)
	}
	cert, certLines := certNone, 0
	for {
		payload, rest, ok := nextPkt(section)
		if !ok {
			break
		}
		section = rest

		if cert != certNone && cert != certDone {
			if cert, err = parseCertLine(payload, certLines, cert, push); err != nil {
				return false, err
			}
			certLines++
			continue
		}

		// git drops one newline from the end of a packet, whatever it holds.
		line := strings.TrimSuffix(payload, "\n")

		if id, ok := strings.CutPrefix(line, "shallow "); ok {
			// A certificate that has ended has given an update.
			if len(push.Updates) > 0 || !isObjectID(id) {
				return false, malformed("the push has an invalid shallow line")
			}
			continue
		}
		if cert == certDone {
			return false, malformed("the push has a packet after its certificate")
		}

		command, capabilities, ok := strings.Cut(line, "\x00")
		if ok {
			if len(push.Updates) > 0 {
				return false, malformed("the push lists capabilities after its first update")
			}
			if hasOptions, err = parseCapabilities(capabilities, push); err != nil {
				return false, err
			}
		}
		if command == "push-cert" {
			if len(push.Updates) > 0 {
				return false, malformed("the push has both a certificate and unsigned updates")
			}
			push.Signed = true
			cert = certHeader
			continue
		}
		if err := addUpdate(command, push); err != nil {
			return false, err
		}
	}
	if cert != certNone && cert != certDone {
		return false, malformed("the push ends inside its certificate")
	}
	return hasOptions, nil
}

// signatureStarts are the lines git takes for the start of a signature
// (gpg-interface.c). One this list lacks is read as an update, and refused.
var signatureStarts = [...]string{
	"-----BEGIN PGP SIGNATURE-----",
	"-----BEGIN PGP MESSAGE-----",
	"-----BEGIN SIGNED MESSAGE-----",
	"-----BEGIN SSH SIGNATURE-----",
}

func isSignatureStart(line string) bool {
	for _, start := range signatureStarts {
		if strings.HasPrefix(line, start) {
			return true
		}
	}
	return false
}

// parseCertLine reads the n-th packet of a push certificate, which is in part,
// and returns the part the next one is in.
//
// git joins the packets into one text and searches it: the updates run from the
// first blank line to the last line that starts a signature. So that this reader
// and git find the same ones, each packet must be one whole line, and the lines
// must be a header, one blank line, the updates, and one signature.
func parseCertLine(payload string, n int, part certPart, push *logical.GitPushDescriptor) (certPart, error) {
	line, ok := strings.CutSuffix(payload, "\n")
	if !ok || strings.ContainsAny(line, "\n\x00") {
		return part, malformed("the push certificate has a packet that is not one line")
	}
	if line == "push-cert-end" {
		if part != certSignature {
			return part, malformed("the push certificate has no signature")
		}
		return certDone, nil
	}

	switch part {
	case certHeader:
		switch {
		case isSignatureStart(line):
			return part, malformed("the push certificate has a signature in its header")
		case line != "":
			return certHeader, nil
		case n == 0:
			return part, malformed("the push certificate has no header")
		}
		return certUpdates, nil

	case certUpdates:
		if isSignatureStart(line) {
			if len(push.Updates) == 0 {
				return part, malformed("the push certificate has no update")
			}
			return certSignature, nil
		}
		return certUpdates, addUpdate(line, push)

	default:
		if isSignatureStart(line) {
			return part, malformed("the push certificate has two signatures")
		}
		if _, _, _, ok := cutUpdate(line); ok {
			return part, malformed("the push certificate has an update after its signature starts")
		}
		return certSignature, nil
	}
}

// cutUpdate splits "<old> <new> <ref>". ok is false when the line does not have
// that shape. The ref is not checked.
func cutUpdate(line string) (oldID, newID, ref string, ok bool) {
	oldID, rest, _ := strings.Cut(line, " ")
	newID, ref, ok = strings.Cut(rest, " ")
	ok = ok && len(oldID) == len(newID) && isObjectID(oldID) && isObjectID(newID)
	return oldID, newID, ref, ok
}

// addUpdate reads one update line into push.
func addUpdate(line string, push *logical.GitPushDescriptor) error {
	oldID, newID, ref, ok := cutUpdate(line)
	if !ok {
		return malformed("the push has a line that is not a ref update")
	}
	if len(push.Updates) > 0 && len(push.Updates[0].Old) != len(oldID) {
		return malformed("the push has object ids of two lengths")
	}

	action := logical.GitRefActionUpdate
	switch {
	case isZeroID(newID):
		action = logical.GitRefActionDelete
	case isZeroID(oldID):
		action = logical.GitRefActionCreate
	}
	// git deletes a ref right under refs/ but does not create or move one.
	if !isRefName(ref, action == logical.GitRefActionDelete) {
		return malformed("the push names a ref git does not accept")
	}
	push.Updates = append(push.Updates, logical.GitRefUpdate{Ref: ref, Old: oldID, New: newID, Action: action})
	return nil
}

// isObjectID reports whether s is a SHA-1 or SHA-256 object id in lower-case hex,
// as every client sends it. git reads upper case too, but then uses the
// lower-case id, which a rule on the id as sent would not see.
func isObjectID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isZeroID(id string) bool { return strings.Trim(id, "0") == "" }

// parseCapabilities reads the client's capability list. git finds a capability
// after any whitespace, with or without a value; this takes printable words one
// space apart, so there is one way to split the list. git's own list starts with
// a space.
func parseCapabilities(list string, push *logical.GitPushDescriptor) (hasOptions bool, err error) {
	list = strings.TrimPrefix(list, " ")
	for more := list != ""; more; {
		var word string
		word, list, more = strings.Cut(list, " ")
		if !isPrintableWord(word) {
			return false, malformed("the push has an invalid capability list")
		}
		name, _, _ := strings.Cut(word, "=")
		switch name {
		case "report-status", "report-status-v2":
			push.ReportStatus = true
		case "side-band-64k":
			push.SideBand = true
		case "push-options":
			hasOptions = true
		}
	}
	return hasOptions, nil
}

// isPrintableWord reports whether s is one or more printable ASCII characters
// other than the space.
func isPrintableWord(s string) bool {
	for i := range len(s) {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return s != ""
}

func parsePushOptions(section string, packets int, push *logical.GitPushDescriptor, canonical CanonicalPushOption) error {
	if packets > maxPushOptions {
		return malformed("the push has too many push options")
	}
	if packets > 0 {
		push.Options = make([]logical.GitPushOption, 0, packets)
	}
	for {
		payload, rest, ok := nextPkt(section)
		if !ok {
			return nil
		}
		section = rest

		option := strings.TrimSuffix(payload, "\n")
		if !isPlainOption(option) {
			return malformed("the push has an invalid push option")
		}
		name, value, known := canonical(option)
		if !known {
			name, _, _ = strings.Cut(option, "=")
			value = ""
		}
		push.Options = append(push.Options, logical.GitPushOption{Name: name, Value: value, Known: known})
	}
}

// optionSpace is what a host may trim from around the parts of a push option.
const optionSpace = " \t\n\v\f\r"

// isPlainOption reports whether an option has one reading. These have more:
//   - a NUL, where git cuts the option, or a newline;
//   - a "." at the start, or bytes that are not UTF-8: a host that searches for
//     "<namespace>.<key>" can find one after them;
//   - whitespace a host may trim, at either end or beside the "." or the "=" of
//     the option's name.
func isPlainOption(option string) bool {
	if option == "" || option[0] == '.' || strings.ContainsAny(option, "\n\x00") || !utf8.ValidString(option) {
		return false
	}
	name, value, _ := strings.Cut(option, "=")
	namespace, key, _ := strings.Cut(name, ".")
	return isTrimmed(value) && isTrimmed(namespace) && isTrimmed(key)
}

func isTrimmed(s string) bool { return strings.Trim(s, optionSpace) == s }

// IsPushOptionPattern reports whether pattern is one a push option rule can use:
// "*" alone, an option a push may carry, by its name ("ci.skip") or with its
// value ("ci.variable=A=1"), or the start of one followed by "*".
func IsPushOptionPattern(pattern string) bool {
	prefix, glob := strings.CutSuffix(pattern, "*")
	if strings.Contains(prefix, "*") || strings.HasPrefix(prefix, "=") {
		return false
	}
	if glob {
		// An option can start with prefix if it can go on with a letter.
		return isPlainOption(prefix + "x")
	}
	return isPlainOption(pattern)
}

// isRefName reports whether git accepts a push to ref: check_refname_format on
// what follows "refs/". oneLevel accepts a name right under refs/.
func isRefName(ref string, oneLevel bool) bool {
	name, ok := strings.CutPrefix(ref, "refs/")
	if !ok || name == "@" || strings.HasSuffix(name, ".") {
		return false
	}
	for levels := 1; ; levels++ {
		component, rest, more := strings.Cut(name, "/")
		if !isRefComponent(component) {
			return false
		}
		if !more {
			return oneLevel || levels > 1
		}
		name = rest
	}
}

func isRefComponent(s string) bool {
	if s == "" || s[0] == '.' || strings.HasSuffix(s, ".lock") {
		return false
	}
	var last byte
	for i := range len(s) {
		c := s[i]
		switch {
		case c <= ' ' || c == 0x7f:
			return false
		case c == '.' && last == '.', c == '{' && last == '@':
			return false
		}
		switch c {
		case ':', '?', '[', '\\', '^', '~', '*':
			return false
		}
		last = c
	}
	return true
}

// IsRefPattern reports whether pattern is one a ref rule can use: "*" alone, or
// the full name of a ref a push may create or move ("refs/heads/main"), or the
// start of one, from "refs/" on, followed by "*" ("refs/heads/agent/*"). A name
// right under refs/, which a push can only delete, needs the "*" form.
func IsRefPattern(pattern string) bool {
	if pattern == "*" {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		// A name can start with prefix if it can go on with a letter.
		return isRefName(prefix+"x", true)
	}
	return isRefName(pattern, false)
}

// PushStatusReport encodes the answer of a host that refused every update of a
// push. reasons holds one reason per update, on one line. git prints each beside
// its ref: " ! [remote rejected] main -> main (<reason>)".
//
// ok is false when the client asked for no report, or when an update can't be
// reported: its line does not fit in a packet, or its reason holds a control
// character or is not UTF-8. No report is better than one that skips a ref.
func PushStatusReport(push *logical.GitPushDescriptor, reasons []string) (body []byte, ok bool) {
	const unpackOK = "unpack ok\n"
	if !push.ReportStatus || len(reasons) != len(push.Updates) {
		return nil, false
	}

	size := pktHeaderSize + len(unpackOK) + len(pktFlush)
	for i, update := range push.Updates {
		n := pktHeaderSize + len("ng ") + len(update.Ref) + len(" ") + len(reasons[i]) + len("\n")
		if n > maxPktSize || strings.ContainsFunc(reasons[i], unicode.IsControl) || !utf8.ValidString(reasons[i]) {
			return nil, false
		}
		size += n
	}

	report := make([]byte, 0, size)
	report = appendPktSize(report, pktHeaderSize+len(unpackOK))
	report = append(report, unpackOK...)
	for i, update := range push.Updates {
		start := len(report)
		report = append(report, pktFlush...) // the length, set below
		report = append(report, "ng "...)
		report = append(report, update.Ref...)
		report = append(report, ' ')
		report = append(report, reasons[i]...)
		report = append(report, '\n')
		appendPktSize(report[:start], len(report)-start)
	}
	report = append(report, pktFlush...)
	if !push.SideBand {
		return report, true
	}

	// The report travels as data in band 1, cut without regard to its packets.
	const band, chunk = "\x01", maxPktSize - pktHeaderSize - 1
	body = make([]byte, 0, size+(size/chunk+1)*(pktHeaderSize+len(band))+len(pktFlush))
	for len(report) > 0 {
		n := min(len(report), chunk)
		body = appendPktSize(body, pktHeaderSize+len(band)+n)
		body = append(body, band...)
		body = append(body, report[:n]...)
		report = report[n:]
	}
	return append(body, pktFlush...), true
}

// appendPktSize appends a packet's length prefix. size counts the prefix.
func appendPktSize(b []byte, size int) []byte {
	const digits = "0123456789abcdef"
	return append(b, digits[size>>12&0xf], digits[size>>8&0xf], digits[size>>4&0xf], digits[size&0xf])
}
