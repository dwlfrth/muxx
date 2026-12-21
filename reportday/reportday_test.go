package reportday

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mjl-/bstore"
)

var errLimit = errors.New("over limit")

// TestLimits checks the limits on size: a report over MaxReportSize, and reports
// passing MaxBytesPerDay for all senders together. Counts alone let a report of
// a few KB in the mail take 45 MB of database.
func TestLimits(t *testing.T) {
	if _, err := Size(strings.Repeat("x", MaxReportSize), errLimit); !errors.Is(err, errLimit) {
		t.Fatalf("report over MaxReportSize: got err %v, expected errLimit", err)
	}
	if n, err := Size("x", errLimit); n != 3 || err != nil {
		t.Fatalf("small report: got %d, %v, expected 3 bytes", n, err)
	}

	ctx := context.Background()
	db, err := bstore.Open(ctx, filepath.Join(t.TempDir(), "test.db"), nil, ReportDay{})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	add := func(size int64) error {
		return db.Write(ctx, func(tx *bstore.Tx) error { return Add(tx, 1, 1000, size, errLimit) })
	}
	if err := add(MaxBytesPerDay - 1); err != nil {
		t.Fatalf("add under the daily size: %v", err)
	}
	if err := add(2); !errors.Is(err, errLimit) {
		t.Fatalf("add passing the daily size: got err %v, expected errLimit", err)
	}
	if err := add(1); err != nil {
		t.Fatalf("add reaching the daily size: %v", err)
	}
}
