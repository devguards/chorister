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
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
	"k8s.io/client-go/kubernetes"

	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/report"
)

func newAdminAccessCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "access",
		Short: "Show who can reach what in an application, next to what it declares",
		Long: `Compares what an application declares with what the network policies in the cluster allow: into, out of and
between its domains and sandboxes. Each line is one path with a verdict:

  declared-and-open       as it should be
  declared-but-closed     it is declared, but some policy is missing or refuses it, or a domain is isolated
  OPEN-BUT-NOT-DECLARED   nobody declared it, and a policy allows it or none closes it
  unknown                 a policy says something that this command can't interpret

What is closed and not declared has no line. The command fails if a path is open and not declared, or if
something could not be judged, so a pipeline can use it. It reads policies and sends no traffic.

Pods on the network of their node are listed below the table. No network policy applies to them.`,
		Example: `  chorister admin access --app myproduct
  chorister admin access --app myproduct --output json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			name, _ := cmd.Flags().GetString("app")
			if name == "" {
				return fmt.Errorf("--app is required")
			}
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			app, err := query.NewQuerier(c).GetApplication(cmd.Context(), name)
			if err != nil {
				return err
			}
			clientset, err := getKubeClientset(cmd)
			if err != nil {
				return err
			}
			matrix, err := access.Check(cmd.Context(), c, agentLogs(clientset), app)
			if err != nil {
				return err
			}
			if format := getOutputFormat(cmd); format == "json" || format == "yaml" {
				err = renderOutput(cmd.OutOrStdout(), format, matrix, nil)
			} else {
				printAccess(cmd.OutOrStdout(), matrix)
			}
			if err != nil {
				return err
			}
			if n := matrix.Count(); n.NotDeclared > 0 || n.Unknown > 0 {
				return fmt.Errorf("%d path(s) are open and not declared, %d could not be judged", n.NotDeclared, n.Unknown)
			}
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	addOutputFlag(cmd)
	return cmd
}

func printAccess(w io.Writer, m *access.Matrix) {
	table := report.TableData{Headers: []string{"VERDICT", "FROM", "TO", "PORTS", "DECLARED BY", "ALLOWED BY", "WHY"}}
	for i := range m.Rows {
		r := &m.Rows[i]
		ports := r.Ports
		if len(r.Only) > 0 {
			ports += " (" + shorten(r.Only, 3) + ")"
		}
		table.Rows = append(table.Rows, []string{string(r.Verdict), r.From, r.To, ports,
			strings.Join(r.DeclaredBy, "; "), strings.Join(r.AllowedBy, "; "), r.Why})
	}
	renderTable(w, &table)
	n := m.Count()
	_, _ = fmt.Fprintf(w, "\n%d path(s) as declared, %d declared but closed, %d open but not declared, %d unknown. "+
		"%d pairs were compared.\n",
		n.Open, n.Closed, n.NotDeclared, n.Unknown, m.Compared)
	for _, section := range []struct {
		title string
		lines []string
	}{
		{"Could not be checked", m.Unchecked},
		{"Asked for by one side only, or not valid, so not open", m.NotAgreed},
		{"Pods on the network of their node, which reach every pod on it", m.OnNodeNetwork},
		{"Notes", m.Notes},
	} {
		if len(section.lines) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(w, "\n%s:\n", section.title)
		for _, line := range section.lines {
			_, _ = fmt.Fprintf(w, "  - %s\n", safeText(line))
		}
	}
}

func shorten(items []string, most int) string {
	if len(items) <= most {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:most], ", "), len(items)-most)
}

// agentLogs reads what the agents of Cilium say, or what chorister remembers of it.
func agentLogs(clientset kubernetes.Interface) *access.AgentLogs {
	logs := access.NewAgentLogs(clientset)
	logs.Unverified = true
	return logs
}
