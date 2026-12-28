package integration

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/vesforge/webhooks/store/mysql"
)

func TestMySQLIntegration(t *testing.T) {
	dsn := os.Getenv("MYSQL_DSN")
	if dsn == "" {
		t.Skip("MYSQL_DSN not set")
	}

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("PingContext: %v", err)
	}

	store, err := mysql.New(db, mysql.WithTablePrefix("it"))
	if err != nil {
		t.Fatalf("mysql.New: %v", err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	reset := func(t *testing.T) {
		t.Helper()
		for _, table := range []string{
			"it_webhook_delivery_attempts",
			"it_webhook_deliveries",
			"it_webhook_endpoints",
			"it_webhook_inbound_events",
		} {
			if _, err := db.ExecContext(ctx, "TRUNCATE TABLE "+table); err != nil {
				t.Fatalf("TRUNCATE %s: %v", table, err)
			}
		}
	}

	runWebhooksIntegrationSuite(t, db, store, reset)

	for _, cfr := range []string{"true", "false"} {
		t.Run("InboundDedup_clientFoundRows="+cfr, func(t *testing.T) {
			sep := "&"
			if !strings.Contains(dsn, "?") {
				sep = "?"
			}
			cfrDB, err := sql.Open("mysql", dsn+sep+"clientFoundRows="+cfr)
			if err != nil {
				t.Fatalf("sql.Open clientFoundRows=%s: %v", cfr, err)
			}
			t.Cleanup(func() { _ = cfrDB.Close() })
			cfrDB.SetMaxOpenConns(1)
			cfrStore, err := mysql.New(cfrDB, mysql.WithTablePrefix("it"))
			if err != nil {
				t.Fatalf("mysql.New: %v", err)
			}
			reset(t)
			ts := time.Now().UTC().Truncate(time.Microsecond)
			in := cfrStore.Inbound()
			if ok, err := in.RecordIfAbsent(ctx, "stripe", "Evt-A", ts, ts.Add(time.Hour)); err != nil || !ok {
				t.Fatalf("fresh insert: ok=%v err=%v", ok, err)
			}
			if ok, err := in.RecordIfAbsent(ctx, "stripe", "Evt-A", ts, ts.Add(time.Hour)); err != nil || ok {
				t.Fatalf("active duplicate: ok=%v err=%v", ok, err)
			}
			if ok, err := in.RecordIfAbsent(ctx, "stripe", "evt-a", ts, ts.Add(time.Hour)); err != nil || !ok {
				t.Fatalf("case-distinct id: ok=%v err=%v", ok, err)
			}
			if ok, err := in.RecordIfAbsent(ctx, "stripe", "Evt-A", ts.Add(2*time.Hour), ts.Add(3*time.Hour)); err != nil || !ok {
				t.Fatalf("expired reclaim: ok=%v err=%v", ok, err)
			}
			if ok, err := in.RecordIfAbsent(ctx, "stripe", "Evt-B", ts.Add(2*time.Hour), ts.Add(3*time.Hour)); err != nil || !ok {
				t.Fatalf("fresh after reclaim: ok=%v err=%v", ok, err)
			}
		})
	}
}
