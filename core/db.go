// Package core defines domain types, sentinel errors, store interfaces,
// transaction helpers, and an in-memory store for webhooks.
package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
)

// ErrInvalidIdentifier is returned when a SQL schema or table prefix contains unsafe characters or exceeds length limits.
var ErrInvalidIdentifier = errors.New("webhooks: invalid SQL identifier")

const (
	// MaxSchemaLength is the maximum allowed byte length for a SQL schema name.
	MaxSchemaLength = 63
	// MaxTablePrefixLength is the maximum allowed byte length for a SQL table prefix
	// so prefix + "_" + longest index name fits within the 63-byte identifier limit.
	MaxTablePrefixLength = 20
)

// DBTX abstracts query execution across *sql.DB and *sql.Tx.
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// TxExtractor retrieves an active transaction from ctx, returning nil when none is present.
type TxExtractor func(ctx context.Context) DBTX

type txContextKey struct{}

// IsNilDBTX reports whether tx is nil or holds a typed-nil value.
func IsNilDBTX(tx DBTX) bool {
	if tx == nil {
		return true
	}
	rv := reflect.ValueOf(tx)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

// WithTx attaches an active database transaction to ctx.
// Passing nil or a typed-nil DBTX clears any transaction previously attached to ctx.
func WithTx(ctx context.Context, tx DBTX) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if IsNilDBTX(tx) {
		return context.WithValue(ctx, txContextKey{}, nil)
	}
	return context.WithValue(ctx, txContextKey{}, tx)
}

// TxFromContext retrieves a non-nil transaction attached via WithTx.
func TxFromContext(ctx context.Context) (DBTX, bool) {
	if ctx == nil {
		return nil, false
	}
	tx, ok := ctx.Value(txContextKey{}).(DBTX)
	if !ok || IsNilDBTX(tx) {
		return nil, false
	}
	return tx, true
}

// ValidateSQLIdentifier checks that name is empty or matches [a-zA-Z_][a-zA-Z0-9_]*
// and does not exceed MaxSchemaLength bytes.
func ValidateSQLIdentifier(name string) error {
	return validateSQLIdentifierMax(name, MaxSchemaLength)
}

// ValidateTablePrefix checks that prefix is empty or matches [a-zA-Z_][a-zA-Z0-9_]*
// and does not exceed MaxTablePrefixLength bytes.
func ValidateTablePrefix(prefix string) error {
	return validateSQLIdentifierMax(prefix, MaxTablePrefixLength)
}

func validateSQLIdentifierMax(name string, maxLen int) error {
	if name == "" {
		return nil
	}
	if len(name) > maxLen {
		return fmt.Errorf("%w: %q exceeds maximum length %d", ErrInvalidIdentifier, name, maxLen)
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		isLetter := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 && !isLetter {
			return fmt.Errorf("%w: %q", ErrInvalidIdentifier, name)
		}
		if !isLetter && !isDigit {
			return fmt.Errorf("%w: %q", ErrInvalidIdentifier, name)
		}
	}
	return nil
}
