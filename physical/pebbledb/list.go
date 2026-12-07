package pebbledb

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/cockroachdb/pebble"
)

// page is what a list asks for.
type page struct {
	prefix, after string
	limit         int
}

// child returns the name that key, which starts with the page's prefix, gives
// the list: what follows the prefix, up to and with the first slash.
func (p page) child(key string) string {
	rest := key[len(p.prefix):]
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return rest[:i+1]
	}
	return rest
}

// includes reports whether the page holds name, its limit aside.
func (p page) includes(name string) bool {
	return p.after == "" || name > p.after
}

// full reports whether the page holds as many names as it can.
func (p page) full(names []string) bool {
	return p.limit > 0 && len(names) >= p.limit
}

// overlay holds a transaction's writes over the state it reads. A nil value is
// a deletion.
type overlay map[string][]byte

// names returns the names o's entries give p, sorted.
func (o overlay) names(p page) []string {
	var names []string
	for key, value := range o {
		if value == nil || !strings.HasPrefix(key, p.prefix) {
			continue
		}
		if name := p.child(key); p.includes(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func (o overlay) deletes(key []byte) bool {
	value, ok := o[string(key)]
	return ok && value == nil
}

// list returns the names p asks for, from r with o over it.
func list(ctx context.Context, r pebble.Reader, o overlay, p page) ([]string, error) {
	prefix := []byte(p.prefix)
	iter, err := r.NewIter(&pebble.IterOptions{LowerBound: prefix, UpperBound: prefixEnd(prefix)})
	if err != nil {
		return nil, err
	}
	names, err := listIter(ctx, iter, o, p)
	if err = errors.Join(err, iter.Close()); err != nil {
		return nil, err
	}
	return names, nil
}

// listIter is list on an iterator over the keys that start with p's prefix.
// Once a folder is in the list, or comes before the page, the rest of its keys
// are skipped, not read: a list costs what it returns, whatever its folders
// hold.
func listIter(ctx context.Context, iter *pebble.Iterator, o overlay, p page) ([]string, error) {
	// Both the stored names and the written ones come sorted.
	var names []string
	written := o.names(p)

	// A name past after belongs to a key past prefix+after.
	prefix := []byte(p.prefix)
	seek := append(bytes.Clone(prefix), p.after...)
	valid := iter.SeekGE(seek)
	for n := 0; valid && !p.full(names); n++ {
		// Only keys the transaction deleted make this loop longer than the list.
		if n%128 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}

		key := iter.Key()
		if o.deletes(key) {
			valid = iter.Next()
			continue
		}

		rest := key[len(prefix):]
		slash := bytes.IndexByte(rest, '/')
		if slash >= 0 {
			rest = rest[:slash+1]
		}
		name := string(rest)

		if p.includes(name) {
			for len(written) > 0 && written[0] <= name && !p.full(names) {
				if written[0] < name {
					names = append(names, written[0])
				}
				written = written[1:]
			}
			if p.full(names) {
				break
			}
			names = append(names, name)
		}

		if slash < 0 {
			valid = iter.Next()
			continue
		}
		// '0' is the byte after '/'.
		seek = append(seek[:len(prefix)], name...)
		seek[len(seek)-1] = '0'
		valid = iter.SeekGE(seek)
	}
	if err := iter.Error(); err != nil {
		return nil, err
	}

	for len(written) > 0 && !p.full(names) {
		names = append(names, written[0])
		written = written[1:]
	}
	return names, nil
}

// prefixEnd returns the first key after every key that starts with prefix, nil
// when there is none.
func prefixEnd(prefix []byte) []byte {
	end := bytes.Clone(prefix)
	for i := len(end) - 1; i >= 0; i-- {
		if end[i] != 0xff {
			end[i]++
			return end[:i+1]
		}
	}
	return nil
}
