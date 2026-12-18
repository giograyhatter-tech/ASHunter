package store

import (
	"path/filepath"
	"testing"
)

// An older scan resumed and finished after a newer one is the latest result.
func TestLastDoneByFinishTime(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.AddAS(64500, "test"); err != nil {
		t.Fatal(err)
	}
	r1, _ := s.CreateRun(64500, "manual", struct{}{}, 256)
	r2, _ := s.CreateRun(64500, "manual", struct{}{}, 256)
	s.DB.Exec(`UPDATE runs SET status='done', finished=200 WHERE id=?`, r2)
	s.DB.Exec(`UPDATE runs SET status='done', finished=300 WHERE id=?`, r1)

	if r, ok := s.LastDone(64500, 0); !ok || r.ID != r1 {
		t.Fatalf("LastDone = %d, want %d (finished last)", r.ID, r1)
	}
	if r, ok := s.LastDone(64500, r1); !ok || r.ID != r2 {
		t.Fatalf("LastDone before #%d = %d, want %d", r1, r.ID, r2)
	}
	if r, ok := s.LatestDone(64500, r1); !ok || r.ID != r2 {
		t.Fatalf("LatestDone excluding #%d = %d, want %d", r1, r.ID, r2)
	}
	if _, ok := s.LastDone(64500, r2); ok {
		t.Fatalf("nothing finished before #%d", r2)
	}
}
