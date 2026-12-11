package store

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetListDatabaseFilterInstanceScope(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		filter   string
		wantSQL  string
		wantArgs []any
	}{
		{
			name:     "project instance",
			filter:   `instance == "projects/project-a/instances/instance-a"`,
			wantSQL:  "(db.instance = $1 AND instance.project = $2)",
			wantArgs: []any{"instance-a", "project-a"},
		},
		{
			name:     "workspace instance",
			filter:   `instance == "instances/instance-a"`,
			wantSQL:  "(db.instance = $1 AND instance.project IS NULL)",
			wantArgs: []any{"instance-a"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			query, err := GetListDatabaseFilter("default", tt.filter)
			require.NoError(t, err)

			sql, args, err := query.ToSQL()
			require.NoError(t, err)
			require.Equal(t, tt.wantSQL, sql)
			require.Equal(t, tt.wantArgs, args)
		})
	}
}

func TestGetListDatabaseFilterDataSource(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		filter   string
		wantSQL  string
		wantArgs []any
	}{
		{
			name:     "host equals",
			filter:   `host == "db.example.com"`,
			wantSQL:  "(instance.metadata -> 'dataSources' @> jsonb_build_array(jsonb_build_object('host', $1::text)))",
			wantArgs: []any{"db.example.com"},
		},
		{
			name:     "port equals",
			filter:   `port == "5432"`,
			wantSQL:  "(instance.metadata -> 'dataSources' @> jsonb_build_array(jsonb_build_object('port', $1::text)))",
			wantArgs: []any{"5432"},
		},
		{
			name:     "host and port",
			filter:   `host == "db.example.com" && port == "5432"`,
			wantSQL:  "((instance.metadata -> 'dataSources' @> jsonb_build_array(jsonb_build_object('host', $1::text)) AND instance.metadata -> 'dataSources' @> jsonb_build_array(jsonb_build_object('port', $2::text))))",
			wantArgs: []any{"db.example.com", "5432"},
		},
		{
			name:     "host contains keeps the case",
			filter:   `host.contains("DB.Example")`,
			wantSQL:  "(EXISTS (SELECT 1 FROM jsonb_array_elements(instance.metadata -> 'dataSources') AS ds WHERE ds ->> 'host' LIKE $1 ESCAPE '\\'))",
			wantArgs: []any{"%DB.Example%"},
		},
		{
			name:     "port contains",
			filter:   `port.contains("543")`,
			wantSQL:  "(EXISTS (SELECT 1 FROM jsonb_array_elements(instance.metadata -> 'dataSources') AS ds WHERE ds ->> 'port' LIKE $1 ESCAPE '\\'))",
			wantArgs: []any{"%543%"},
		},
		{
			name:     "name contains is still lowercased",
			filter:   `name.contains("Orders") && host == "db.example.com"`,
			wantSQL:  "((LOWER(db.name) LIKE $1 ESCAPE '\\' AND instance.metadata -> 'dataSources' @> jsonb_build_array(jsonb_build_object('host', $2::text))))",
			wantArgs: []any{"%orders%", "db.example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			query, err := GetListDatabaseFilter("default", tt.filter)
			require.NoError(t, err)

			sql, args, err := query.ToSQL()
			require.NoError(t, err)
			require.Equal(t, tt.wantSQL, sql)
			require.Equal(t, tt.wantArgs, args)
		})
	}
}

func TestGetListDatabaseFilterDataSourceErrors(t *testing.T) {
	t.Parallel()
	for _, filter := range []string{`port == 5432`, `instance_id.contains("a")`} {
		_, err := GetListDatabaseFilter("default", filter)
		require.Error(t, err, filter)
	}
}
