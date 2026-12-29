package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
)

// Asset is a host that the operator has rated.
type Asset struct {
	HostName    string // in lower case
	Criticality string // low, medium, high or critical
	Description string
}

// Indicator is an address or network that a threat feed warns about.
type Indicator struct {
	Feed        string
	Network     netip.Prefix
	Description string
}

// Lists stores what operators import to enrich events.
type Lists struct{ db *sql.DB }

// NewLists returns the lists in db.
func NewLists(db *sql.DB) *Lists { return &Lists{db} }

// ReplaceAssets stores these assets in place of all earlier ones, and returns
// how many those were.
func (l *Lists) ReplaceAssets(ctx context.Context, assets []Asset) (removed int64, err error) {
	hosts, criticalities, descriptions := make([]string, len(assets)), make([]string, len(assets)), make([]string, len(assets))
	for i, a := range assets {
		hosts[i], criticalities[i], descriptions[i] = a.HostName, a.Criticality, a.Description
	}
	removed, err = l.replace(ctx,
		`DELETE FROM assets`, nil,
		`INSERT INTO assets (host_name, criticality, description) SELECT * FROM unnest($1::text[], $2::text[], $3::text[])`,
		[]any{hosts, criticalities, descriptions})
	if err != nil {
		return 0, fmt.Errorf("replace assets: %w", err)
	}
	return removed, nil
}

// ReplaceIndicators stores these indicators in place of all earlier ones from
// the same feed, and returns how many those were.
func (l *Lists) ReplaceIndicators(ctx context.Context, feed string, indicators []Indicator) (removed int64, err error) {
	networks, descriptions := make([]string, len(indicators)), make([]string, len(indicators))
	for i, x := range indicators {
		networks[i], descriptions[i] = x.Network.String(), x.Description
	}
	removed, err = l.replace(ctx,
		`DELETE FROM threat_indicators WHERE feed = $1`, []any{feed},
		`INSERT INTO threat_indicators (feed, network, description) SELECT $1, n::cidr, d FROM unnest($2::text[], $3::text[]) AS t (n, d)`,
		[]any{feed, networks, descriptions})
	if err != nil {
		return 0, fmt.Errorf("replace indicators: %w", err)
	}
	return removed, nil
}

// replace runs both statements or neither.
func (l *Lists) replace(ctx context.Context, remove string, removeArgs []any, insert string, insertArgs []any) (removed int64, err error) {
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after a commit
	result, err := tx.ExecContext(ctx, remove, removeArgs...)
	if err != nil {
		return 0, err
	}
	if removed, err = result.RowsAffected(); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, insert, insertArgs...); err != nil {
		return 0, err
	}
	return removed, tx.Commit()
}

// AssetsVersion returns a text that changes with every import.
func (l *Lists) AssetsVersion(ctx context.Context) (string, error) {
	return l.version(ctx, `SELECT concat_ws('/', count(*), max(imported_at)) FROM assets`)
}

// IndicatorsVersion returns a text that changes with every import.
func (l *Lists) IndicatorsVersion(ctx context.Context) (string, error) {
	return l.version(ctx, `SELECT concat_ws('/', count(*), max(imported_at)) FROM threat_indicators`)
}

func (l *Lists) version(ctx context.Context, query string) (version string, err error) {
	if err := l.db.QueryRowContext(ctx, query).Scan(&version); err != nil {
		return "", fmt.Errorf("check for a new import: %w", err)
	}
	return version, nil
}

// Assets returns all assets.
func (l *Lists) Assets(ctx context.Context) ([]Asset, error) {
	return readAll(ctx, l.db, `SELECT host_name, criticality, description FROM assets`,
		func(rows *sql.Rows, a *Asset) error { return rows.Scan(&a.HostName, &a.Criticality, &a.Description) })
}

// Indicators returns the indicators of all feeds, ordered by feed.
func (l *Lists) Indicators(ctx context.Context) ([]Indicator, error) {
	return readAll(ctx, l.db, `SELECT feed, text(network), description FROM threat_indicators ORDER BY feed`,
		func(rows *sql.Rows, x *Indicator) error {
			var network string
			err := rows.Scan(&x.Feed, &network, &x.Description)
			if err == nil {
				x.Network, err = netip.ParsePrefix(network)
			}
			return err
		})
}

// querier is a database or a transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func readAll[T any](ctx context.Context, db querier, query string, scan func(*sql.Rows, *T) error, args ...any) ([]T, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("read list: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err reports failures
	var all []T
	for rows.Next() {
		var x T
		if err := scan(rows, &x); err != nil {
			return nil, fmt.Errorf("read list: %w", err)
		}
		all = append(all, x)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read list: %w", err)
	}
	return all, nil
}
