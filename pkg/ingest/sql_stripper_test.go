package ingest

import (
	"errors"
	"strings"
	"testing"
)

func TestStripSQLLiterals(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty",
			in:   "",
			want: "",
		},
		{
			name: "explain_filter_with_mrn_ssn_age",
			in:   "Seq Scan on v2_orders  (cost=0.00..154.00 rows=42 width=128)\n  Filter: (mrn = '12345678' AND ssn = '123-45-6789' AND age > 42)",
			want: "Seq Scan on v2_orders  (cost=?..? rows=? width=?)\n  Filter: (mrn = ? AND ssn = ? AND age > ?)",
		},
		{
			name: "escaped_single_quotes_doubled_and_backslash",
			in:   `WHERE last = 'O''Brien' AND note = 'it\'s a path\\' AND tag = 'ok'`,
			want: `WHERE last = ? AND note = ? AND tag = ?`,
		},
		{
			name: "unclosed_single_quote_fail_closed",
			in:   "Filter: (ssn = '123-45-6789",
			want: "Filter: (ssn = ?",
		},
		{
			name: "dollar_quoted_literals_and_positional_params",
			in:   "SELECT col_2 FROM table1 WHERE body = $$secret 123-45-6789$$ AND tag = $phi$JANE DOE$phi$ AND id = $1",
			want: "SELECT col_2 FROM table1 WHERE body = ? AND tag = ? AND id = $1",
		},
		{
			name: "unclosed_dollar_quote_fail_closed",
			in:   "Filter: (payload = $raw$123-45-6789",
			want: "Filter: (payload = ?",
		},
		{
			name: "hex_and_binary_literals",
			in:   "WHERE raw = 0xDEADBEEF AND mask = 0X1a2b AND bits = 0b1010 AND h = X'0A1B' AND b = B'1100'",
			want: "WHERE raw = ? AND mask = ? AND bits = ? AND h = ? AND b = ?",
		},
		{
			name: "standalone_numeric_literals",
			in:   "WHERE score > 98.6 AND rate <= .5 AND delta = 1.2e-5 AND id IN (1, 2, 3) LIMIT 50;",
			want: "WHERE score > ? AND rate <= ? AND delta = ? AND id IN (?, ?, ?) LIMIT ?;",
		},
		{
			name: "preserve_keywords_and_identifiers_with_digits",
			in:   "SELECT col_2, p95_ms, v2_orders.id, table1.sha256 FROM v2_orders JOIN table1 ON table1.col_2 = v2_orders.col_2",
			want: "SELECT col_2, p95_ms, v2_orders.id, table1.sha256 FROM v2_orders JOIN table1 ON table1.col_2 = v2_orders.col_2",
		},
		{
			name: "prefixed_escape_and_unicode_strings",
			in:   "WHERE a = E'line1\\nline2' AND b = N'sample'",
			want: "WHERE a = ? AND b = ?",
		},
		{
			name: "no_space_operators",
			in:   "Filter: ((id=12345) AND (score>=99.5))",
			want: "Filter: ((id=?) AND (score>=?))",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := StripSQLLiterals(tc.in)
			if got != tc.want {
				t.Fatalf("StripSQLLiterals mismatch:\n got: %q\nwant: %q", got, tc.want)
			}
		})
	}
}

func TestRejectRawRowData(t *testing.T) {
	dumps := []string{
		"INSERT INTO records (id, ssn) VALUES (1, '123-45-6789');",
		"insert into schema.events values ('a', 2);",
		"INSERT\n  INTO analytics.tbl(a,b)\n  VALUES\n  (1, 2)",
		"INSERT IGNORE INTO audit_rows (k) VALUES ('v');",
	}
	for _, d := range dumps {
		if err := RejectRawRowData(d); err == nil {
			t.Fatalf("expected RejectRawRowData to reject %q", d)
		} else if !errors.Is(err, ErrRawRowDataDisallowed) {
			t.Fatalf("expected ErrRawRowDataDisallowed for %q, got %v", d, err)
		}
	}

	allowed := []string{
		"Seq Scan on v2_orders (cost=0.00..10.00 rows=1 width=8)",
		"Insert on v2_orders (cost=0.00..0.01 rows=1 width=8)",
		"INSERT INTO v2_orders_summary SELECT col_2, COUNT(*) FROM v2_orders GROUP BY col_2",
		"CREATE TABLE v2_orders (id BIGINT, p95_ms DOUBLE PRECISION);",
	}
	for _, a := range allowed {
		if err := RejectRawRowData(a); err != nil {
			t.Fatalf("expected RejectRawRowData to allow %q, got %v", a, err)
		}
	}
}

func TestSanitizeWarehouseProfileText(t *testing.T) {
	t.Run("strips_explain_literals_cleanly", func(t *testing.T) {
		raw := "Seq Scan on v2_orders  (cost=0.00..154.00 rows=42 width=128)\n  Filter: (mrn = '12345678' AND ssn = '123-45-6789' AND age > 42)"
		got, err := SanitizeWarehouseProfileText(raw)
		if err != nil {
			t.Fatalf("expected clean sanitized profile, got err: %v", err)
		}
		if strings.Contains(got, "12345678") || strings.Contains(got, "123-45-6789") || strings.Contains(got, "42") {
			t.Fatalf("literal leaked into sanitized output: %q", got)
		}
		if !strings.Contains(got, "v2_orders") || !strings.Contains(got, "mrn = ?") || !strings.Contains(got, "ssn = ?") || !strings.Contains(got, "age > ?") {
			t.Fatalf("expected identifiers and placeholders preserved, got: %q", got)
		}
	})

	t.Run("rejects_insert_values_row_dump", func(t *testing.T) {
		_, err := SanitizeWarehouseProfileText("INSERT INTO records (id, code) VALUES (1, 'A123')")
		if !errors.Is(err, ErrRawRowDataDisallowed) {
			t.Fatalf("expected ErrRawRowDataDisallowed, got %v", err)
		}
	})

	t.Run("rejects_remaining_dlp_violation", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{"unquoted_email", "comment: owner admin@example.org"},
			{"hl7_pid", "PID|1||99887766^^^HOSP^MR||DOE^JANE||19800101|F"},
			{"patient_name_label", "error context patient_name: Jane Doe"},
			{"patient_name_after_strip", "Filter: (patient_name = 'Jane Doe')"},
			{"alnum_mrn", "comment: MRN: A12345678"},
			{"secret_token", "comment: token ghp_syntheticTokenValue99"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := SanitizeWarehouseProfileText(tc.raw)
				if !errors.Is(err, ErrDLPViolation) {
					t.Fatalf("expected ErrDLPViolation for %q, got %v", tc.raw, err)
				}
			})
		}
	})

	t.Run("scrubs_double_quoted_numeric_ssn", func(t *testing.T) {
		got, err := SanitizeWarehouseProfileText(`column "123-45-6789" missing`)
		if err != nil {
			t.Fatalf("expected scrubbed output after literal stripping, got err: %v", err)
		}
		if strings.Contains(got, "123") || strings.Contains(got, "6789") {
			t.Fatalf("numeric SSN segments leaked into sanitized output: %q", got)
		}
	})
}
