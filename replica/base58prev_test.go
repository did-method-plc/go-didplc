package replica

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/did-method-plc/go-didplc/didplc"
)

func TestBase58Prev(t *testing.T) {
	for _, name := range []string{"log_base58_prev", "log_base58_prev_tombstone"} {
		t.Run(name, func(t *testing.T) {
			b, err := os.ReadFile("../testdata/" + name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var log []didplc.LogEntry
			if err := json.Unmarshal(b, &log); err != nil {
				t.Fatal(err)
			}
			if err := didplc.VerifyOpLog(log); err != nil {
				t.Errorf("VerifyOpLog: %v", err)
			}
			ctx := context.Background()
			store, err := NewGormOpStore("sqlite://"+t.TempDir()+"/x.db", slog.Default())
			if err != nil {
				t.Fatal(err)
			}
			keyIdx := make([]int, len(log))
			for i, e := range log {
				ts, err := time.Parse(time.RFC3339, e.CreatedAt)
				if err != nil {
					t.Fatal(err)
				}
				p, err := didplc.VerifyOperation(ctx, store, e.DID, e.Operation.AsOperation(), ts)
				if err != nil {
					t.Errorf("op %d refused: %v", i, err)
					continue
				}
				keyIdx[i] = p.KeyIndex
				if p.OpCid != e.CID {
					t.Errorf("op %d CID changed", i)
				}
				if err := store.CommitOperations(ctx, []*didplc.PreparedOperation{p}); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i+1 < len(log); i++ {
				e, err := store.GetEntry(ctx, log[i].DID, log[i].CID)
				if err != nil || e == nil {
					t.Errorf("op %d missing", i)
					continue
				}
				if e.LastChild != log[i+1].CID {
					t.Errorf("op %d last_child = %q, want %q", i, e.LastChild, log[i+1].CID)
				}
				if len(e.AllowedKeys) != keyIdx[i+1] {
					t.Errorf("op %d has %d allowed keys, want %d", i, len(e.AllowedKeys), keyIdx[i+1])
				}
			}
		})
	}
}
