package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// A file of nothing but bad rows stops at 50 problems, whichever check rejects the rows: the
// cap is not only reached after an accepted row.
func TestSystemsCSVProblemsAreCapped(t *testing.T) {
	var dupIDs, badYears strings.Builder
	dupIDs.WriteString("id\n")
	badYears.WriteString("id,dataLifetimeYears\n")
	for i := 1; i <= 5000; i++ {
		dupIDs.WriteString("7\n")
		badYears.WriteString(strconv.Itoa(i) + ",ten\n")
	}
	for name, raw := range map[string]string{
		"not a system id": "id\n" + strings.Repeat("x\n", 5000),
		"no id":           "owner,id\n" + strings.Repeat("someone\n", 5000),
		"appears twice":   dupIDs.String(),
		"bad years":       badYears.String(),
		"invalid field":   "id,environment\n" + strings.Repeat("1,nonsense\n", 5000),
	} {
		_, problems, refusal := parseSystemsCSV([]byte(raw))
		if refusal != "" {
			t.Fatalf("%s: refused: %s", name, refusal)
		}
		if len(problems) != maxCSVProblems+1 {
			t.Errorf("%s: %d problems, want %d and a stop", name, len(problems), maxCSVProblems)
			continue
		}
		if last := problems[len(problems)-1]; last != "too many problems; stopping" {
			t.Errorf("%s: last problem = %q", name, last)
		}
	}

	// A few problems are all reported, with no stop.
	_, problems, _ := parseSystemsCSV([]byte("id\nx\ny\n"))
	if len(problems) != 2 {
		t.Errorf("two bad rows gave %d problems: %q", len(problems), problems)
	}
}

// A systems CSV waits for an upload slot like the other large uploads, so only a bounded
// number are parsed at once; a client that gives up while waiting is answered 503.
func TestSystemsCSVImportWaitsForUploadSlot(t *testing.T) {
	for i := 0; i < cap(uploadSlots); i++ {
		uploadSlots <- struct{}{}
	}
	t.Cleanup(func() {
		for i := 0; i < cap(uploadSlots); i++ {
			<-uploadSlots
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/systems/import.csv", strings.NewReader("id,owner\n1,x\n"))
	req.Header.Set("Content-Type", "text/csv")
	rec := httptest.NewRecorder()
	(&Server{}).importSystemsCSV(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("with every upload slot taken: %d %s, want 503", rec.Code, rec.Body)
	}
}
