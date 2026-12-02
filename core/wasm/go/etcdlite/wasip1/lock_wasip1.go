//go:build wasip1

package fileutil

import "os"

// There is one process per file store on wasip1 and no flock: locking is a no-op.
func TryLockFile(path string, flag int, perm os.FileMode) (*LockedFile, error) {
	file, err := os.OpenFile(path, flag, perm)
	if err != nil {
		return nil, err
	}
	return &LockedFile{file}, nil
}

func LockFile(path string, flag int, perm os.FileMode) (*LockedFile, error) {
	return TryLockFile(path, flag, perm)
}
