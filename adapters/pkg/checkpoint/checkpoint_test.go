package checkpoint

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAndRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.ckpt")

	if err := Write(path, 12345); err != nil {
		t.Fatalf("Write: %v", err)
	}

	offset, ok, err := Read(path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true")
	}
	if offset != 12345 {
		t.Errorf("offset = %d, want 12345", offset)
	}
}

func TestRead_Missing(t *testing.T) {
	offset, ok, err := Read("/nonexistent/checkpoint")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Error("expected ok=false for missing file")
	}
	if offset != 0 {
		t.Errorf("offset = %d, want 0", offset)
	}
}

func TestRead_Empty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.ckpt")
	os.WriteFile(path, []byte(""), 0644)

	offset, ok, err := Read(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Error("expected ok=false for empty file")
	}
	if offset != 0 {
		t.Errorf("offset = %d, want 0", offset)
	}
}

func TestRead_Corrupt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "corrupt.ckpt")
	os.WriteFile(path, []byte("not_a_number\n"), 0644)

	offset, ok, err := Read(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Error("expected ok=false for corrupt file")
	}
	if offset != 0 {
		t.Errorf("offset = %d, want 0", offset)
	}
}

func TestWrite_Overwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overwrite.ckpt")

	if err := Write(path, 100); err != nil {
		t.Fatalf("Write(100): %v", err)
	}
	if err := Write(path, 200); err != nil {
		t.Fatalf("Write(200): %v", err)
	}

	offset, ok, err := Read(path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true")
	}
	if offset != 200 {
		t.Errorf("offset = %d, want 200", offset)
	}
}

func TestWrite_Atomic(t *testing.T) {
	// Verify that after a successful Write, the checkpoint file exists
	// and no temp files are left behind.
	dir := t.TempDir()
	path := filepath.Join(dir, "atomic.ckpt")

	if err := Write(path, 42); err != nil {
		t.Fatalf("Write: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if e.Name() != "atomic.ckpt" {
			t.Errorf("leftover temp file: %s", e.Name())
		}
	}
}
