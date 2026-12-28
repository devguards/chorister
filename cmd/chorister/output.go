/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/diff"
	"github.com/chorister-dev/chorister/internal/report"
	"github.com/spf13/cobra"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

// addOutputFlag adds the --output flag to a command.
func addOutputFlag(cmd *cobra.Command) {
	cmd.Flags().StringP("output", "o", "table", "Output format: table, json, yaml")
}

// getOutputFormat reads the --output flag value.
func getOutputFormat(cmd *cobra.Command) string {
	f, _ := cmd.Flags().GetString("output")
	return f
}

// renderOutput dispatches to the appropriate formatter based on --output flag.
// data is the structured object (for json/yaml), tableData is for table output.
func renderOutput(w io.Writer, format string, data any, tableData *report.TableData) error {
	switch format {
	case "json":
		return renderJSON(w, data)
	case "yaml":
		return renderYAML(w, data)
	default:
		if tableData != nil {
			renderTable(w, tableData)
			return nil
		}
		// Fall back to JSON for non-table data
		return renderJSON(w, data)
	}
}

// renderJSON marshals data as indented JSON.
func renderJSON(w io.Writer, data any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(data)
}

// renderYAML marshals data as YAML.
func renderYAML(w io.Writer, data any) error {
	b, err := yaml.Marshal(data)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// renderTable renders TableData as aligned ASCII columns.
func renderTable(w io.Writer, td *report.TableData) {
	if td == nil || len(td.Headers) == 0 {
		return
	}

	rows := make([][]string, len(td.Rows))
	for i, row := range td.Rows {
		for _, cell := range row {
			rows[i] = append(rows[i], safeText(cell))
		}
	}

	// Calculate column widths
	widths := make([]int, len(td.Headers))
	for i, h := range td.Headers {
		widths[i] = len(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) && len(cell) > widths[i] {
				widths[i] = len(cell)
			}
		}
	}

	// Print header
	var headerParts []string
	for i, h := range td.Headers {
		headerParts = append(headerParts, padRight(h, widths[i]))
	}
	fmt.Fprintln(w, strings.Join(headerParts, "  "))

	// Print rows
	for _, row := range rows {
		var parts []string
		for i := range td.Headers {
			cell := ""
			if i < len(row) {
				cell = row[i]
			}
			parts = append(parts, padRight(cell, widths[i]))
		}
		fmt.Fprintln(w, strings.Join(parts, "  "))
	}
}

// renderObject shows people what somebody declared and how it is: the fields of the spec, the plain
// ones of the status and the conditions. It leaves out what may be a secret, as for approvers.
func renderObject(w io.Writer, obj client.Object) error {
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return err
	}
	status, _ := object["status"].(map[string]any)
	var conditions []metav1.Condition
	if list, ok := status["conditions"]; ok {
		data, err := json.Marshal(list)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &conditions); err != nil {
			return err
		}
	}
	maps.DeleteFunc(status, func(_ string, value any) bool { return !isPlain(value) })

	kind := reflect.TypeOf(obj).Elem().Name()
	_, err = fmt.Fprintf(w, "%s %s in %s\n", kind, safeText(obj.GetName()), safeText(obj.GetNamespace()))
	for _, part := range []struct {
		title  string
		fields any
	}{{"DECLARED", object["spec"]}, {"HOW IT IS", status}} {
		fields, ferr := diff.Fields(nil, part.fields)
		if ferr != nil {
			return ferr
		}
		if len(fields) == 0 {
			continue
		}
		table := &report.TableData{Headers: []string{part.title, "VALUE"}}
		for _, field := range fields {
			table.Rows = append(table.Rows, []string{field.Path, withoutQuotes(field.To)})
		}
		_, _ = fmt.Fprintln(w)
		renderTable(w, table)
	}
	if len(conditions) > 0 {
		table := &report.TableData{Headers: []string{"CONDITION", "STATUS", "REASON", "MESSAGE"}}
		for _, c := range conditions {
			table.Rows = append(table.Rows, []string{c.Type, string(c.Status), c.Reason, c.Message})
		}
		_, _ = fmt.Fprintln(w)
		renderTable(w, table)
	}
	if pr, ok := obj.(*choristerv1alpha1.ChoPromotionRequest); ok && pr.Status.Content != nil {
		_, _ = fmt.Fprintln(w)
		return printPromotionContent(w, pr)
	}
	return err
}

// isPlain says whether value fits into a cell: it is no object, and no list with one.
func isPlain(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		return false
	case []any:
		return !slices.ContainsFunc(v, func(item any) bool { return !isPlain(item) })
	}
	return true
}

// withoutQuotes is a value as people read it: a text without the quotes of JSON, if it needs none.
func withoutQuotes(value string) string {
	if text, ok := strings.CutPrefix(value, `"`); ok && !strings.Contains(text, `\"`) {
		return strings.TrimSuffix(text, `"`)
	}
	return value
}

// renderStatusSummary renders a StatusSummary as key-value pairs for table mode.
func renderStatusSummary(w io.Writer, ss *report.StatusSummary) {
	_, _ = fmt.Fprintf(w, "Name:  %s\n", safeText(ss.Name))
	_, _ = fmt.Fprintf(w, "Phase: %s\n", safeText(ss.Phase))

	if len(ss.Details) > 0 {
		fmt.Fprintln(w, "")
		// Sort keys for deterministic output
		keys := sortedKeys(ss.Details)
		maxKeyLen := 0
		for _, k := range keys {
			if len(k) > maxKeyLen {
				maxKeyLen = len(k)
			}
		}
		for _, k := range keys {
			_, _ = fmt.Fprintf(w, "  %s  %s\n", padRight(k+":", maxKeyLen+1), safeText(ss.Details[k]))
		}
	}

	if len(ss.Conditions) > 0 {
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Conditions:")
		td := &report.TableData{
			Headers: []string{"TYPE", "STATUS", "REASON", "MESSAGE"},
		}
		for _, c := range ss.Conditions {
			td.Rows = append(td.Rows, []string{c.Type, c.Status, c.Reason, c.Message})
		}
		renderTable(w, td)
	}
}

// safeText is report.SafeText.
func safeText(s string) string { return report.SafeText(s) }

// safeLine writes one line, whatever others put into args.
func safeLine(b *strings.Builder, format string, args ...any) {
	b.WriteString(safeText(fmt.Sprintf(format, args...)) + "\n")
}

// progress returns a function that tells whoever waits how far a command has come. It writes
// to stderr, so that the output can still be read by a program.
func progress(cmd *cobra.Command) func(string) {
	return func(s string) { cmd.PrintErrln(safeText(s)) }
}

// safeError is safeText for an error. Our own messages may have several lines, so
// the ones after the first are indented to tell them from output.
func safeError(err error) string {
	lines := strings.Split(err.Error(), "\n")
	for i := range lines {
		lines[i] = safeText(lines[i])
	}
	return strings.Join(lines, "\n  ")
}

func padRight(s string, width int) string {
	if len(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-len(s))
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// Simple insertion sort for small maps
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}
