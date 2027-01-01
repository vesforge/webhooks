package webhooks

import (
	"context"
	"errors"
	"fmt"

	"go.laravel.com/db"

	"github.com/vesforge/webhooks/core"
	"github.com/vesforge/webhooks/store/mysql"
	"github.com/vesforge/webhooks/store/postgres"
)

var (
	// ErrUnsupportedDialect is returned when the configured database dialect
	// is not supported by vesforge/webhooks (supported: postgres, mysql, mariadb).
	ErrUnsupportedDialect = errors.New("webhooks/laravel: unsupported database dialect")
	// ErrDatabaseUnavailable is returned when no usable database connection is present in ctx.
	ErrDatabaseUnavailable = errors.New("webhooks/laravel: database connection unavailable")
	// ErrSchemaUnsupported is returned when Config.Schema is set for a MySQL or MariaDB connection.
	ErrSchemaUnsupported = errors.New("webhooks/laravel: Config.Schema is only supported on postgres")
)

func safeResolveDB(ctx context.Context, connection string) (conn *db.DB, err error) {
	if ctx == nil {
		return nil, ErrDatabaseUnavailable
	}
	defer func() {
		if recover() != nil {
			conn = nil
			err = ErrDatabaseUnavailable
		}
	}()
	if connection != "" {
		conn = db.From(db.Connection(ctx, connection))
	} else {
		conn = db.From(ctx)
	}
	if conn == nil || conn.Pool() == nil {
		return nil, ErrDatabaseUnavailable
	}
	return conn, nil
}

func safePoolDB(ctx context.Context, connection string) (conn *db.DB, err error) {
	if ctx == nil {
		return nil, ErrDatabaseUnavailable
	}
	defer func() {
		if recover() != nil {
			conn = nil
			err = ErrDatabaseUnavailable
		}
	}()
	poolCtx := db.Outside(ctx)
	if connection != "" {
		conn = db.From(db.Connection(poolCtx, connection))
	} else {
		conn = db.From(poolCtx)
	}
	if conn == nil || conn.Pool() == nil {
		return nil, ErrDatabaseUnavailable
	}
	return conn, nil
}

func isTransactionHandle(ctx context.Context, conn *db.DB) (isTx bool) {
	if conn == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			isTx = false
		}
	}()
	if conn.InTransaction() {
		return true
	}
	return db.From(db.Outside(conn.Context(ctx))) != conn
}

// TxExtractor returns a core.TxExtractor that reads the active transaction from
// go.laravel.com/db contexts. When ctx carries no active transaction on the
// configured connection, it returns nil so the store falls back to its *sql.DB pool.
//
// TxExtractor("") binds to whichever active transaction is on ctx. Callers mixing
// multiple connections should use StoresFromContext, which scopes extraction to
// the resolved connection pool.
func TxExtractor(connection string) core.TxExtractor {
	return func(ctx context.Context) core.DBTX {
		if ctx == nil {
			return nil
		}
		if tx, ok := core.TxFromContext(ctx); ok {
			return tx
		}
		conn, err := safeResolveDB(ctx, connection)
		if err != nil || conn == nil || !isTransactionHandle(ctx, conn) {
			return nil
		}
		return conn
	}
}

// StoresFromContext builds a dialect-matched core.Store from the go.laravel.com/db
// connection in ctx. Its transaction extractor is scoped to the resolved connection
// pool to prevent cross-connection transaction leakage.
func StoresFromContext(ctx context.Context, cfg Config) (core.Store, error) {
	baseConn, err := safeResolveDB(ctx, cfg.Connection)
	if err != nil {
		return nil, err
	}
	if baseConn.Pool() == nil {
		return nil, ErrDatabaseUnavailable
	}
	extractor := func(callCtx context.Context) core.DBTX {
		if callCtx == nil {
			return nil
		}
		if tx, ok := core.TxFromContext(callCtx); ok {
			return tx
		}
		callConn, err := safeResolveDB(callCtx, cfg.Connection)
		if err != nil || callConn == nil || !isTransactionHandle(callCtx, callConn) {
			return nil
		}
		if callConn.Pool() != baseConn.Pool() {
			return nil
		}
		return callConn
	}

	switch baseConn.Dialect() {
	case db.Postgres:
		opts := []postgres.Option{
			postgres.WithTxExtractor(extractor),
		}
		if cfg.Schema != "" {
			opts = append(opts, postgres.WithSchema(cfg.Schema))
		}
		if cfg.TablePrefix != "" {
			opts = append(opts, postgres.WithTablePrefix(cfg.TablePrefix))
		}
		st, err := postgres.New(baseConn.Pool(), opts...)
		if err != nil {
			return nil, err
		}
		return st, nil

	case db.MySQL, db.MariaDB:
		if cfg.Schema != "" {
			return nil, ErrSchemaUnsupported
		}
		opts := []mysql.Option{
			mysql.WithTxExtractor(extractor),
		}
		if cfg.TablePrefix != "" {
			opts = append(opts, mysql.WithTablePrefix(cfg.TablePrefix))
		}
		st, err := mysql.New(baseConn.Pool(), opts...)
		if err != nil {
			return nil, err
		}
		return st, nil

	default:
		return nil, fmt.Errorf("%w: %v", ErrUnsupportedDialect, baseConn.Dialect())
	}
}

func migrateFromContext(ctx context.Context, cfg Config) error {
	conn, err := safePoolDB(ctx, cfg.Connection)
	if err != nil {
		return err
	}
	switch conn.Dialect() {
	case db.Postgres:
		var opts []postgres.Option
		if cfg.Schema != "" {
			opts = append(opts, postgres.WithSchema(cfg.Schema))
		}
		if cfg.TablePrefix != "" {
			opts = append(opts, postgres.WithTablePrefix(cfg.TablePrefix))
		}
		st, err := postgres.New(conn.Pool(), opts...)
		if err != nil {
			return err
		}
		return st.Migrate(ctx)

	case db.MySQL, db.MariaDB:
		if cfg.Schema != "" {
			return ErrSchemaUnsupported
		}
		var opts []mysql.Option
		if cfg.TablePrefix != "" {
			opts = append(opts, mysql.WithTablePrefix(cfg.TablePrefix))
		}
		st, err := mysql.New(conn.Pool(), opts...)
		if err != nil {
			return err
		}
		return st.Migrate(ctx)

	default:
		return fmt.Errorf("%w: %v", ErrUnsupportedDialect, conn.Dialect())
	}
}
