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

package evidence

import (
	"strings"
	"testing"

	"github.com/chorister-dev/chorister/internal/access"
)

// The ways between domains stand first and one by one. What every program needs is one line for each reason, and
// what nobody declared is never folded into anything.
func TestPathsInWords(t *testing.T) {
	const dns, api, all = "kube-system/kube-dns", "the Kubernetes API server", "everything"
	part := func(app, account string) string {
		return "shop-data/" + app + " (none runs now) (pods labelled app=" + app + ", io.cilium.k8s.policy.serviceaccount=data-ledger-" + account + ")"
	}
	row := func(from, to, ports, by string) access.Row {
		r := access.Row{From: from, To: to, Ports: ports, DeclaredBy: []string{by}, Verdict: access.Open}
		if by == "" {
			r.DeclaredBy, r.Verdict = nil, access.NotDeclared
		}
		return r
	}
	const needsAPI = "ChoDatabase, which needs the API server to run"
	closed := row("shop-web (all pods)", "shop-data/api", "TCP 8080", "consumes of domain web, supplies of domain data")
	closed.Verdict, closed.Why = access.Closed, "a rule"
	m := &access.Matrix{Rows: []access.Row{
		row("shop-data (other pods)", dns, "UDP 53", "dns"),
		row("shop-data (all pods)", "shop-data (all pods)", all, "same domain"),
		row("shop-web (all pods)", "shop-web (all pods)", all, "same domain"),
		row(part("StackGresCluster", "patroni"), api, "TCP 6443", needsAPI),
		row(part("StackGresCluster", "backup"), api, "TCP 6443", needsAPI),
		row(part("StackGresBackup", "patroni"), api, "TCP 6443", needsAPI),
		row(part("StackGresCluster", "patroni"), dns, "UDP 53", ""),
		row(part("StackGresCluster", "backup"), dns, "UDP 53", ""),
		row("shop-web/cart", dns, "UDP 53", "dns"),
		row("shop-web (all pods)", "shop-data/data-ledger", "TCP 6432",
			"consumes of domain web, supplies of domain data: ChoDatabase ledger, port 5432 of its Service, login shop.web to ledger (read)"),
		row("stats-night (all pods)", "shop-data/api", "TCP 8080", "link night of application stats for domain night, supplies of domain data of application shop"),
		row("shop-web/cart", "pay.example.com", "TCP 443", "ChoNetwork shop-web/out egress, allowlist of the application"),
		row(part("StackGresCluster", "patroni"), "s3.example.com", "TCP 443", "databaseBackups of the ChoCluster"),
		row(part("StackGresCluster", "patroni"), "store/minio", "TCP 9000", "databaseBackups of the ChoCluster"),
		closed,
	}}
	said := func(m *access.Matrix) string {
		s := newSummary(&Manifest{Application: shop}, &content{access: m})
		s.accessNow()
		return s.String()
	}
	out := said(m)
	want := []string{
		"### Not as declared\n",
		"| " + part("StackGresCluster", "patroni") + " | " + dns + " | UDP 53 | **YES, NOT DECLARED** | - |",
		"| " + part("StackGresCluster", "backup") + " | " + dns + " | UDP 53 | **YES, NOT DECLARED** | - |",
		"| shop-web (all pods) | shop-data/api | TCP 8080 | **no, though declared** | ",
		"### From one domain to another\n",
		"| shop-web (all pods) | shop-data/data-ledger | TCP 6432 | consumes of domain web, ",
		"| stats-night (all pods) | shop-data/api | TCP 8080 | link night of",
		"### To and from the world outside\n",
		"| shop-web/cart | pay.example.com | TCP 443 | ChoNetwork",
		"| the databases of shop-data | s3.example.com | TCP 443 | databaseBackups of", // It leaves the cluster.
		"### What programs need from the cluster\n",
		"| shop-data (other pods); shop-web/cart | " + dns + " | UDP 53 | dns |",
		"| the databases of shop-data; what starts the backups of the databases in shop-data | " + api + " | TCP 6443 | " + needsAPI + " |",
		"| the databases of shop-data | store/minio | TCP 9000 | databaseBackups of",
		"### Inside one domain or sandbox\n",
		"| shop-data (all pods); shop-web (all pods) | the same place | any port | same domain |",
		"- **consumes** and **supplies**: ",
		"- **link**: ",
		"- **port 5432 of its Service**: ",
		"- **(read)**: ",
		"- **dns**: ",
		"- **" + needsAPI + "**: ",
	}
	expectText(t, out, want, []string{"(write)", "**metrics of"})
	for at, i := 0, 0; i < len(want); i++ { // In this order.
		next := strings.Index(out, want[i])
		if next < at {
			t.Errorf("%q stands too early", want[i])
		}
		at = next
	}
	expectText(t, said(&access.Matrix{Rows: m.Rows[1:3]}), []string{
		"### From one domain to another\n\nNo such way is open as declared.\n",
		"### To and from the world outside\n\nNo such way is open as declared.\n",
	}, []string{"### Not as declared", "### What programs need"})
}
