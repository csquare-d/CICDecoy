// Package checkpoint provides atomic file-offset checkpointing for adapters.
//
// Adapters use this to persist the byte offset they have read up to in a
// honeypot log file. On restart the adapter can resume from that position
// instead of re-reading the entire log or skipping to the end.
//
// Writes are atomic: data is written to a temporary file in the same
// directory, then renamed over the target path so a crash mid-write never
// leaves a corrupt checkpoint.
package checkpoint

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Read loads the byte offset stored in path. If the file does not exist or
// contains unparseable data, it returns (0, false, nil) so the caller can
// fall back to its default seek behaviour. Only real I/O errors (permission
// denied, etc.) are returned as errors.
func Read(path string) (int64, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("read checkpoint %s: %w", path, err)
	}

	s := strings.TrimSpace(string(data))
	if s == "" {
		return 0, false, nil
	}

	offset, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		// Corrupt checkpoint -- caller should fall back to default.
		return 0, false, nil
	}

	return offset, true, nil
}

// Write atomically persists offset to path. It writes to a temporary file
// in the same directory and renames it over the target so a crash never
// leaves a half-written checkpoint.
func Write(path string, offset int64) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ckpt-*")
	if err != nil {
		return fmt.Errorf("create temp checkpoint: %w", err)
	}
	tmpName := tmp.Name()

	_, writeErr := fmt.Fprintf(tmp, "%d\n", offset)
	closeErr := tmp.Close()

	if writeErr != nil {
		os.Remove(tmpName)
		return fmt.Errorf("write temp checkpoint: %w", writeErr)
	}
	if closeErr != nil {
		os.Remove(tmpName)
		return fmt.Errorf("close temp checkpoint: %w", closeErr)
	}

	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rename checkpoint: %w", err)
	}

	return nil
}
