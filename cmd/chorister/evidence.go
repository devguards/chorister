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
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/evidence"
	"github.com/chorister-dev/chorister/internal/query"
)

func newAdminEvidenceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "evidence",
		Short: "Evidence for an auditor",
	}
	cmd.AddCommand(newAdminEvidenceCollectCmd())
	return cmd
}

func newAdminEvidenceCollectCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "collect",
		Short: "Collect the evidence about an application in one dated bundle",
		Long: `Writes a bundle for somebody who has no access to the cluster: who can reach what, the network
policies, promotions with who approved them, memberships, image scans, compliance checks and the audit log of the
period. SUMMARY.md says in words what is in there. It starts with what is wrong and what could not be checked.
manifest.json has a checksum of every file. The command prints the checksum of the manifest: give it to the auditor in
another way than the bundle.

--since is about the audit log only. Everything else is as it is now.

What can't be read is named in the summary and in the manifest, with the reason. The bundle is written all the
same, and the command fails, unless --allow-partial says that this is fine. A finding is not a failure of this
command.

The bundle holds personal data: who asked, who approved, who has access. The audit log in it is that of the
whole cluster, also with the events of other applications, because its chain can't be checked otherwise. Secrets
are never read.

The audit log is read from Loki. See "chorister admin audit" for how to say where that is.`,
		Example: `  chorister admin evidence collect --app myproduct
  chorister admin evidence collect --app myproduct --since 1y --output audit-2026.tar.gz`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			name, _ := cmd.Flags().GetString("app")
			if name == "" {
				return fmt.Errorf("--app is required")
			}
			since, err := auditSince(cmd)
			if err != nil {
				return err
			}
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)
			app, err := q.GetApplication(cmd.Context(), name)
			if err != nil {
				return err
			}
			collector, err := currentUsername(cmd)
			if err != nil {
				return err
			}
			now := time.Now()
			output, _ := cmd.Flags().GetString("output")
			if output == "" {
				output = fmt.Sprintf("evidence-%s-%s.tar.gz", name, now.UTC().Format("20060102T150405Z"))
			}

			bundle, err := evidence.Collect(cmd.Context(), c, evidence.Request{
				App: app, Collector: collector, Tool: version, Now: now, Since: since,
				AuditLog: func(ctx context.Context) (*audit.Excerpt, error) {
					lokiURL, err := auditLokiURL(ctx, q)
					if err != nil {
						return nil, err
					}
					return q.ReadAuditLog(ctx, lokiURL, since)
				},
			})
			if err != nil {
				return err
			}
			if err := bundle.Write(output); err != nil {
				return fmt.Errorf("write the bundle: %w", err)
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Wrote %s\nDigest: %s\n", output, bundle.Digest())
			_, _ = fmt.Fprintln(out, "It holds personal data. "+
				"Give the digest to the auditor in another way than the bundle, so that they can compare.")
			if missing := bundle.Manifest.Missing; len(missing) > 0 {
				for _, m := range missing {
					cmd.PrintErrf("%s is missing: %s\n", m.File, safeText(m.Reason))
				}
				if partial, _ := cmd.Flags().GetBool("allow-partial"); !partial {
					return fmt.Errorf("the bundle is not complete, %d file(s) could not be collected. "+
						"Use --allow-partial if that is fine", len(missing))
				}
			}
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	cmd.Flags().String("since", "90d", "How far back the audit log goes (e.g. 90d, 1y)")
	cmd.Flags().StringP("output", "o", "", "New file (.tar.gz) or directory (default evidence-APP-TIME.tar.gz)")
	cmd.Flags().Bool("allow-partial", false, "Don't fail if something could not be collected")
	return cmd
}
