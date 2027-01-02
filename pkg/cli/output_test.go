// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestPrinter_StartEntry(t *testing.T) {
	for format, want := range map[OutputFormat]string{
		OutputFormatJSON:  "",
		OutputFormatYAML:  "---\n",
		OutputFormatTable: "",
	} {
		t.Run(string(format), func(t *testing.T) {
			var out bytes.Buffer
			if err := NewPrinterWithWriter(format, true, &out).StartEntry(); err != nil {
				t.Fatal(err)
			}
			if out.String() != want {
				t.Errorf("StartEntry() wrote %q, want %q", out.String(), want)
			}
		})
	}
}

func TestNewPrinter_WithColor(t *testing.T) {
	printer := NewPrinter(OutputFormatTable, false)

	require.NotNil(t, printer)
	assert.Equal(t, OutputFormatTable, printer.format)
	assert.False(t, printer.noColor)
	assert.NotNil(t, printer.writer)
}

func TestNewPrinter_WithoutColor(t *testing.T) {
	printer := NewPrinter(OutputFormatJSON, true)

	require.NotNil(t, printer)
	assert.Equal(t, OutputFormatJSON, printer.format)
	assert.True(t, printer.noColor)
}

func TestNewPrinterWithWriter_WithColor(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinterWithWriter(OutputFormatJSON, false, &buf)

	require.NotNil(t, printer)
	assert.Equal(t, OutputFormatJSON, printer.format)
	assert.False(t, printer.noColor)
	assert.Equal(t, &buf, printer.writer)
}

func TestNewPrinterWithWriter_PrintsToCustomWriter(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinterWithWriter(OutputFormatJSON, true, &buf)

	data := map[string]string{"key": "value"}
	err := printer.Print(data)
	require.NoError(t, err)

	// Verify output went to our buffer
	output := buf.String()
	assert.Contains(t, output, "key")
	assert.Contains(t, output, "value")

	// Verify it is valid JSON
	var result map[string]string
	err = json.Unmarshal(buf.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "value", result["key"])
}

func TestNewPrinterWithWriter_AllFormats(t *testing.T) {
	tests := []struct {
		name   string
		format OutputFormat
	}{
		{"JSON", OutputFormatJSON},
		{"YAML", OutputFormatYAML},
		{"Table", OutputFormatTable},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			printer := NewPrinterWithWriter(tt.format, true, &buf)

			require.NotNil(t, printer)
			assert.Equal(t, tt.format, printer.format)
			assert.True(t, printer.noColor)
			assert.Equal(t, &buf, printer.writer)
		})
	}
}

func TestPrinter_PrintJSON_ValidData(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatJSON, true)
	printer.writer = &buf

	data := map[string]interface{}{
		"name":    "test",
		"version": "1.0.0",
		"active":  true,
	}

	err := printer.Print(data)
	require.NoError(t, err)

	// Verify JSON output
	var result map[string]interface{}
	err = json.Unmarshal(buf.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "test", result["name"])
	assert.Equal(t, "1.0.0", result["version"])
	assert.Equal(t, true, result["active"])
}

func TestPrinter_PrintJSON_EmptyData(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatJSON, true)
	printer.writer = &buf

	data := map[string]interface{}{}

	err := printer.Print(data)
	require.NoError(t, err)

	var result map[string]interface{}
	err = json.Unmarshal(buf.Bytes(), &result)
	require.NoError(t, err)
	assert.Empty(t, result)
}

func TestPrinter_PrintYAML_ValidData(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatYAML, true)
	printer.writer = &buf

	data := map[string]interface{}{
		"name":    "test",
		"version": "1.0.0",
		"active":  true,
	}

	err := printer.Print(data)
	require.NoError(t, err)

	// Verify YAML output
	var result map[string]interface{}
	err = yaml.Unmarshal(buf.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "test", result["name"])
	assert.Equal(t, "1.0.0", result["version"])
	assert.Equal(t, true, result["active"])
}

// yamlTagged has YAML tags and a field order that differ from its JSON
// output, so a printer that reads them is caught.
type yamlTagged struct {
	Zone     string            `json:"zone_id" yaml:"zone"`
	Hidden   string            `json:"-"`
	Empty    string            `json:"empty,omitempty"`
	Untagged int               // JSON: "Untagged"; yaml.v3 alone: "untagged"
	Labels   map[string]string `json:"labels"`
	Nested   []yamlTaggedItem  `json:"nested_items"`
}

type yamlTaggedItem struct {
	ItemID string     `json:"item_id"`
	Parts  [][]string `json:"part_lists"`
}

// printBoth prints data in both formats.
func printBoth(t *testing.T, data interface{}) (jsonText, yamlText string) {
	t.Helper()
	var j, y bytes.Buffer
	require.NoError(t, NewPrinterWithWriter(OutputFormatJSON, true, &j).Print(data))
	require.NoError(t, NewPrinterWithWriter(OutputFormatYAML, true, &y).Print(data))
	return j.String(), y.String()
}

func TestPrinter_YAMLHasTheJSONFieldNames(t *testing.T) {
	tagged := yamlTagged{
		Zone:     "z1",
		Hidden:   "never printed",
		Untagged: 7,
		Labels:   map[string]string{"b": "2", "a": "1"},
		Nested:   []yamlTaggedItem{{ItemID: "i1", Parts: [][]string{{"x", "y"}, {}}}},
	}
	tests := []struct {
		name string
		data interface{}
		key  string
	}{
		{"tagged struct", tagged, "zone_id:"},
		{"proto message", &platformv1.GetVersionResponse{WireVersion: 3}, "wire_version: 3"},
		{"map", map[string]interface{}{"device_id": "d1", "inner": tagged}, "device_id: d1"},
		{"nested list", [][]yamlTagged{{tagged}, {}}, "nested_items:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			jsonText, yamlText := printBoth(t, tt.data)
			assert.Contains(t, yamlText, tt.key)

			var fromYAML interface{}
			require.NoError(t, yaml.Unmarshal([]byte(yamlText), &fromYAML))
			back, err := json.Marshal(fromYAML)
			require.NoError(t, err)
			assert.JSONEq(t, jsonText, string(back))
		})
	}
}

func TestPrinter_YAMLKeepsNumbersAndOrder(t *testing.T) {
	_, got := printBoth(t, struct {
		Zulu  uint64      `json:"zulu"`
		Alpha int64       `json:"alpha"`
		Mike  float64     `json:"mike"`
		Raw   json.Number `json:"raw"`
		Bravo bool        `json:"bravo"`
		Kilo  *int        `json:"kilo"`
		List  []int       `json:"list"`
	}{
		Zulu: math.MaxUint64, Alpha: math.MinInt64, Mike: 0.1,
		Raw: "123456789012345678901234567890", Bravo: true, List: []int{3, 1, 2},
	})
	assert.Equal(t, `zulu: 18446744073709551615
alpha: -9223372036854775808
mike: 0.1
raw: 123456789012345678901234567890
bravo: true
kilo: null
list:
  - 3
  - 1
  - 2
`, got)
}

// TestPrinter_YAMLKeepsStrings: a string YAML would read as another type, or
// that spans lines, is read back as the same string.
func TestPrinter_YAMLKeepsStrings(t *testing.T) {
	want := []string{"", "true", "yes", "null", "~", "0123", "1e3", "18446744073709551615", "2026-12-27", "<<", "a: b", "# c",
		" lead", "trail ", "one\ntwo\n", "\n  indented\nless\n\n", "tab\there", "<a&b>", "\u00e9\u2028"}
	_, text := printBoth(t, want)
	var got []interface{}
	require.NoError(t, yaml.Unmarshal([]byte(text), &got), text)
	require.Len(t, got, len(want))
	for i := range want {
		assert.Equal(t, interface{}(want[i]), got[i], text)
	}
}

// TestPrinter_YAMLKeepsEveryShortString prints every string of up to four
// characters that YAML gives a meaning to, and reads each one back.
func TestPrinter_YAMLKeepsEveryShortString(t *testing.T) {
	alphabet := []string{" ", "\n", "\t", "\r", "a", "#", ":", "-", "<", "0"}
	values, last := []string{""}, []string{""}
	for length := 1; length <= 4; length++ {
		var next []string
		for _, prefix := range last {
			for _, char := range alphabet {
				next = append(next, prefix+char)
			}
		}
		values, last = append(values, next...), next
	}
	var buf bytes.Buffer
	require.NoError(t, NewPrinterWithWriter(OutputFormatYAML, true, &buf).Print(values))
	var got []string
	require.NoError(t, yaml.Unmarshal(buf.Bytes(), &got))
	require.Len(t, got, len(values))
	for i, want := range values {
		if got[i] != want {
			t.Errorf("printed %q, read back %q", want, got[i])
		}
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestPrinter_YAMLErrors(t *testing.T) {
	var buf bytes.Buffer
	err := NewPrinterWithWriter(OutputFormatYAML, true, &buf).Print(map[string]interface{}{"c": make(chan int)})
	var unsupported *json.UnsupportedTypeError
	require.ErrorAs(t, err, &unsupported)
	assert.Empty(t, buf.String())

	full := errors.New("disk full")
	err = NewPrinterWithWriter(OutputFormatYAML, true, failingWriter{full}).Print(map[string]string{"a": "b"})
	assert.ErrorIs(t, err, full)
}

func TestPrinter_PrintYAML_EmptyData(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatYAML, true)
	printer.writer = &buf

	data := map[string]interface{}{}

	err := printer.Print(data)
	require.NoError(t, err)

	var result map[string]interface{}
	err = yaml.Unmarshal(buf.Bytes(), &result)
	require.NoError(t, err)
	assert.Empty(t, result)
}

func TestPrinter_PrintTable_ValidData(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatTable, true)
	printer.writer = &buf

	data := NewTableData("Name", "Version", "Status")
	data.AddRow("platformd", "1.0.0", "active")
	data.AddRow("tpm-service", "2.1.3", "inactive")

	err := printer.Print(*data)
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "NAME")
	assert.Contains(t, output, "VERSION")
	assert.Contains(t, output, "STATUS")
	assert.Contains(t, output, "platformd")
	assert.Contains(t, output, "1.0.0")
	assert.Contains(t, output, "active")
	assert.Contains(t, output, "tpm-service")
	assert.Contains(t, output, "2.1.3")
	assert.Contains(t, output, "inactive")
}

func TestPrinter_PrintTable_EmptyData(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatTable, true)
	printer.writer = &buf

	data := NewTableData("Name", "Version", "Status")

	err := printer.Print(*data)
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "NAME")
	assert.Contains(t, output, "VERSION")
	assert.Contains(t, output, "STATUS")
}

func TestPrinter_PrintTable_NoHeaders(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatTable, true)
	printer.writer = &buf

	data := &TableData{
		Headers: []string{},
		Rows: [][]string{
			{"row1-col1", "row1-col2"},
			{"row2-col1", "row2-col2"},
		},
	}

	err := printer.Print(*data)
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "row1-col1")
	assert.Contains(t, output, "row2-col2")
}

func TestPrinter_Print_InvalidFormat(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormat("invalid"), true)
	printer.writer = &buf

	data := map[string]string{"test": "data"}

	err := printer.Print(data)
	require.Error(t, err)
	assert.IsType(t, ErrInvalidOutputFormat{}, err)
}

func TestPrinter_Print_NonTableDataFallback(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatTable, true)
	printer.writer = &buf

	// Non-TableData should fall back to YAML
	data := map[string]string{"key": "value"}

	err := printer.Print(data)
	require.NoError(t, err)

	var result map[string]string
	err = yaml.Unmarshal(buf.Bytes(), &result)
	require.NoError(t, err)
	assert.Equal(t, "value", result["key"])
}

// NewTableData returns a pointer, and commands pass it on as is: it must
// render as a table, not fall back to YAML.
func TestPrinter_PrintTable_TableDataPointer(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinterWithWriter(OutputFormatTable, true, &buf)

	data := NewTableData("Name", "Synced")
	data.AddRow("pool.ntp.org", "yes")
	require.NoError(t, printer.Print(data))

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	require.Len(t, lines, 2)
	assert.Equal(t, []string{"NAME", "SYNCED"}, strings.Fields(lines[0]))
	assert.Equal(t, []string{"pool.ntp.org", "yes"}, strings.Fields(lines[1]))
	assert.NotContains(t, buf.String(), "headers:", "a table must not render as YAML")
}

func TestPrinter_PrintTable_NilTableDataPointerPrintsNothing(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinterWithWriter(OutputFormatTable, true, &buf)

	var data *TableData
	require.NoError(t, printer.Print(data))
	assert.Empty(t, buf.String())
}

func TestPrinter_PrintSuccess_WithColor(t *testing.T) {
	printer := NewPrinter(OutputFormatTable, false)

	// With color enabled, fatih/color writes to os.Stdout directly
	// We just verify it doesn't panic
	assert.NotPanics(t, func() {
		printer.PrintSuccess("Operation completed")
	})
}

func TestPrinter_PrintSuccess_NoColor(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatTable, true)
	printer.writer = &buf

	printer.PrintSuccess("Operation completed")

	output := buf.String()
	assert.Contains(t, output, "[SUCCESS]")
	assert.Contains(t, output, "Operation completed")
}

func TestPrinter_PrintError_WithColor(t *testing.T) {
	printer := NewPrinter(OutputFormatTable, false)

	assert.NotPanics(t, func() {
		printer.PrintError("Operation failed")
	})
}

func TestPrinter_PrintError_NoColor(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatTable, true)
	printer.writer = &buf

	printer.PrintError("Operation failed")

	output := buf.String()
	assert.Contains(t, output, "[ERROR]")
	assert.Contains(t, output, "Operation failed")
}

func TestPrinter_PrintWarning_WithColor(t *testing.T) {
	printer := NewPrinter(OutputFormatTable, false)

	assert.NotPanics(t, func() {
		printer.PrintWarning("Deprecated feature")
	})
}

func TestPrinter_PrintWarning_NoColor(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatTable, true)
	printer.writer = &buf

	printer.PrintWarning("Deprecated feature")

	output := buf.String()
	assert.Contains(t, output, "[WARNING]")
	assert.Contains(t, output, "Deprecated feature")
}

func TestPrinter_PrintInfo_WithColor(t *testing.T) {
	printer := NewPrinter(OutputFormatTable, false)

	assert.NotPanics(t, func() {
		printer.PrintInfo("Information message")
	})
}

func TestPrinter_PrintInfo_NoColor(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatTable, true)
	printer.writer = &buf

	printer.PrintInfo("Information message")

	output := buf.String()
	assert.Contains(t, output, "[INFO]")
	assert.Contains(t, output, "Information message")
}

func TestPrinter_PrintKeyValue(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatTable, true)
	printer.writer = &buf

	printer.PrintKeyValue("Version", "1.2.3")

	output := buf.String()
	assert.Contains(t, output, "Version")
	assert.Contains(t, output, "1.2.3")
	assert.Contains(t, output, ":")
}

func TestNewTableData_WithHeaders(t *testing.T) {
	data := NewTableData("Col1", "Col2", "Col3")

	require.NotNil(t, data)
	assert.Equal(t, []string{"Col1", "Col2", "Col3"}, data.Headers)
	assert.Empty(t, data.Rows)
}

func TestNewTableData_NoHeaders(t *testing.T) {
	data := NewTableData()

	require.NotNil(t, data)
	assert.Empty(t, data.Headers)
	assert.Empty(t, data.Rows)
}

func TestTableData_AddRow(t *testing.T) {
	data := NewTableData("Name", "Age")

	data.AddRow("Alice", "30")
	data.AddRow("Bob", "25")

	assert.Len(t, data.Rows, 2)
	assert.Equal(t, []string{"Alice", "30"}, data.Rows[0])
	assert.Equal(t, []string{"Bob", "25"}, data.Rows[1])
}

func TestTableData_ComplexScenario(t *testing.T) {
	data := NewTableData("Service", "Status", "Uptime")

	// Initially empty
	assert.True(t, data.IsEmpty())
	assert.Equal(t, 0, data.RowCount())

	// Add some rows
	data.AddRow("daemon", "running", "24h")
	data.AddRow("tpm", "stopped", "0h")
	data.AddRow("sdn", "running", "12h")

	// Should not be empty
	assert.False(t, data.IsEmpty())
	assert.Equal(t, 3, data.RowCount())

	// Verify content
	assert.Equal(t, "daemon", data.Rows[0][0])
	assert.Equal(t, "running", data.Rows[0][1])
	assert.Equal(t, "24h", data.Rows[0][2])
}

func TestPrinter_PrintTable_MismatchedColumns(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatTable, true)
	printer.writer = &buf

	data := NewTableData("Col1", "Col2", "Col3")
	data.AddRow("a", "b")           // Missing column
	data.AddRow("x", "y", "z", "w") // Extra column

	err := printer.Print(*data)
	require.NoError(t, err)

	output := buf.String()
	// Table should still render, even with mismatched columns
	assert.NotEmpty(t, output)
	assert.Contains(t, output, "COL1")
}

func TestPrinter_StructuredOutput_ComplexNested(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatJSON, true)
	printer.writer = &buf

	data := map[string]interface{}{
		"server": map[string]interface{}{
			"host": "example.com",
			"port": 8443,
			"tls": map[string]bool{
				"enabled": true,
			},
		},
		"clients": []string{"client1", "client2"},
	}

	err := printer.Print(data)
	require.NoError(t, err)

	var result map[string]interface{}
	err = json.Unmarshal(buf.Bytes(), &result)
	require.NoError(t, err)

	server := result["server"].(map[string]interface{})
	assert.Equal(t, "example.com", server["host"])
	assert.Equal(t, float64(8443), server["port"])
}

func TestPrinter_MultilineContent(t *testing.T) {
	var buf bytes.Buffer
	printer := NewPrinter(OutputFormatTable, true)
	printer.writer = &buf

	data := NewTableData("Name", "Description")
	data.AddRow("test", "Line 1\nLine 2\nLine 3")

	err := printer.Print(*data)
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "test")
	// Newlines in cells will be preserved in output
	lines := strings.Split(output, "\n")
	assert.True(t, len(lines) > 2)
}

func TestCov964OutputWritesInPrinterFormat(t *testing.T) {
	var buf bytes.Buffer
	cmd := &BaseCommand{printer: NewPrinterWithWriter(OutputFormatJSON, true, &buf)}

	if err := cmd.Output(map[string]string{"name": "cov964"}); err != nil {
		t.Fatalf("Output() error = %v", err)
	}
	want := "{\n  \"name\": \"cov964\"\n}\n"
	if got := buf.String(); got != want {
		t.Errorf("Output() wrote %q, want %q", got, want)
	}
}

func TestCov964OutputRejectsUnknownFormat(t *testing.T) {
	var buf bytes.Buffer
	cmd := &BaseCommand{printer: NewPrinterWithWriter(OutputFormat("xml"), true, &buf)}

	err := cmd.Output("value")
	var formatErr ErrInvalidOutputFormat
	if !errors.As(err, &formatErr) {
		t.Fatalf("Output() error = %v, want ErrInvalidOutputFormat", err)
	}
	if formatErr.Format != "xml" {
		t.Errorf("Format = %q, want %q", formatErr.Format, "xml")
	}
	if buf.Len() != 0 {
		t.Errorf("Output() wrote %q on error, want nothing", buf.String())
	}
}

func TestCov964PrintlnWritesRawLine(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "multi-line report kept verbatim", in: "TPM\n  vendor: x", want: "TPM\n  vendor: x\n"},
		{name: "empty line", in: "", want: "\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			NewPrinterWithWriter(OutputFormatTable, true, &buf).Println(tt.in)
			if got := buf.String(); got != tt.want {
				t.Errorf("Println() wrote %q, want %q", got, tt.want)
			}
		})
	}
}
