//go:build wasip1

package journal

import (
	"errors"
)

func Enabled() bool {
	return false
}

func Send(message string, priority Priority, vars map[string]string) error {
	return errors.New("could not initialize socket to journald")
}

func StderrIsJournalStream() (bool, error) {
	return false, nil
}

func StdoutIsJournalStream() (bool, error) {
	return false, nil
}
