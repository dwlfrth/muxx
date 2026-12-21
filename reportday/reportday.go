// Package reportday limits what DMARC and TLS reports store per UTC day, for all
// senders together: anyone can register domains, so the limits per sender do not
// bound the total.
package reportday

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/mjl-/bstore"
)

// Limits on the size of stored reports, the same for DMARC and TLS reports.
// Counts alone did not bound it: a report with one field of 15 MB, a few KB
// compressed in the mail, took 45 MB of database, kept forever.
const (
	// MaxReportSize is the largest report stored, as JSON. A DMARC report of the
	// 10,000 records allowed, about 500 bytes each, is about 5 MB.
	MaxReportSize = 10 * 1024 * 1024
	// MaxBytesPerDay is what all senders together store per UTC day, as JSON.
	MaxBytesPerDay = 100 * 1024 * 1024
)

// ReportDay counts what was stored on a day. Each report database keeps its own,
// under this type name.
type ReportDay struct {
	Day     string // UTC, as "2006-01-02".
	Records int
	Bytes   int64 // Size of the stored reports, as JSON.
}

// Size returns the size of report as JSON, or errLimit if it is over
// MaxReportSize.
func Size(report any, errLimit error) (int64, error) {
	buf, err := json.Marshal(report)
	if err != nil {
		return 0, fmt.Errorf("measuring report: %v", err)
	}
	if len(buf) > MaxReportSize {
		return 0, fmt.Errorf("%w: report of %d bytes, more than %d", errLimit, len(buf), MaxReportSize)
	}
	return int64(len(buf)), nil
}

// Add adds n records of size bytes to what was stored today, or returns errLimit
// if that would pass max records or MaxBytesPerDay. Call it in the transaction
// that stores them, so a refusal rolls it back.
func Add(tx *bstore.Tx, n, max int, size int64, errLimit error) error {
	rd := ReportDay{Day: time.Now().UTC().Format("2006-01-02")}
	err := tx.Get(&rd)
	if err != nil && err != bstore.ErrAbsent {
		return fmt.Errorf("getting what was stored today: %v", err)
	}
	isNew := err == bstore.ErrAbsent
	if rd.Records+n > max {
		return fmt.Errorf("%w: %d stored today, %d more passes the limit of %d for all senders", errLimit, rd.Records, n, max)
	}
	if rd.Bytes+size > MaxBytesPerDay {
		return fmt.Errorf("%w: %d bytes stored today, %d more passes the limit of %d for all senders", errLimit, rd.Bytes, size, MaxBytesPerDay)
	}
	rd.Records += n
	rd.Bytes += size
	if isNew {
		return tx.Insert(&rd)
	}
	return tx.Update(&rd)
}
