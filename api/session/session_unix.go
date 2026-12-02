//go:build unix

package session

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// privateToUser reports whether fi belongs to the user running this process and
// is closed to everyone else: a directory to all access, a file to writes.
func privateToUser(fi fs.FileInfo, dir bool) bool {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return false
	}
	if dir {
		return fi.Mode().Perm()&0o077 == 0
	}
	return fi.Mode().Perm()&0o022 == 0
}

// readNoFollow reads the regular file at path, refusing it if it is a symbolic
// link when opened, so swapping the file for a link after the caller's Lstat
// gains nothing.
func readNoFollow(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(f)
}
