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

package config

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

const fieldReference = "../docs/reference/fields.md"

// kinds are the kinds in the order in which somebody meets them, with what each is for.
var kinds = []struct{ name, about string }{
	{"ChoApplication", "An application: its domains, the links between them, and its rules. An administrator writes it, in `cho-system`."},
	{"ChoDomainMembership", "Says who may work in a domain, with which role and until when. An administrator writes it, usually with `chorister admin member add`: see [Add and remove people](../people.md)."},
	{"ChoSandbox", "A closed namespace for one person. An administrator writes it, usually with `chorister sandbox create`."},
	{"ChoCompute", "A program or a job. Developers write it."},
	{"ChoDatabase", "A PostgreSQL database, run by StackGres. Developers write it."},
	{"ChoQueue", "A queue (NATS). It asks for no login. Developers write it."},
	{"ChoCache", "A cache (Dragonfly, which speaks the language of Redis). It asks for no login. Developers write it."},
	{"ChoStorage", "Room on a disk. No program can use it yet. Developers write it."},
	{"ChoNetwork", "Ways out to hosts outside the cluster, and in from the internet. Developers write it: see [Let a program call an outside API](../call-an-outside-api.md)."},
	{"ChoPromotionRequest", "Asks to bring a sandbox into production. `chorister promote` writes it: see [Bring a change into production](../promote-and-undo.md)."},
	{"ChoOpeningRequest", "Says what an application wants to open, and who approved it. chorister writes it: see [Who approves a link](../approve-a-link.md)."},
	{"ChoVulnerabilityReport", "Known holes in the images of a domain. chorister writes it."},
	{"ChoCluster", "The settings for the whole cluster. There is one, called `default`, and `chorister setup` makes it."},
}

// note says what a field does today where its description would promise more. Without a note, a field works.
type note struct{ state, text string }

func partly(text string) note   { return note{"Partly", text} }
func notBuilt(text string) note { return note{"Not built", text} }

// notes is the only place that says so. Whoever builds a field takes it out here and in internal/placeholder.
var notes = map[string]map[string]note{
	"ChoApplication": {
		"spec.owners":                                             partly("Shown, gives nobody access."),
		"spec.domains[].owners":                                   partly("Shown, gives nobody access."),
		"spec.domains[].sandbox":                                  notBuilt("The budget and the limit of the application apply."),
		"spec.policy.compliance":                                  partly("What each level changes is in [Security and compliance](../../SECURITY_COMPLIANCE.md). The rest is the same in all."),
		"spec.policy.ha":                                          notBuilt("Everything runs in one cluster, without failover."),
		"spec.policy.promotion.requireTicketRef":                  notBuilt("Promotions without a ticket go through."),
		"spec.policy.network.ingress.allowedIdPs":                 partly("A ChoNetwork can name no other. With an empty list it can name none. But nobody checks a login."),
		"spec.policy.sandbox.budgetAlertThreshold":                notBuilt("Nobody raises an alert."),
		"spec.policy.sandbox.defaultBudgetPerDomain":              partly("Only with rates in the ChoCluster. Over budget no new sandbox is made. Those that are there keep running."),
		"spec.policy.network.egress.allowlist[].criticality":      notBuilt("Nobody measures this host."),
		"spec.policy.network.egress.allowlist[].expectedLatency":  notBuilt("Nobody measures this host."),
		"spec.policy.network.egress.allowlist[].alertOnErrorRate": notBuilt("Nobody measures this host or raises an alert."),
		"status.phase":                                            partly("Always `Active`. Look at the conditions instead."),
		"status.egressHealth":                                     notBuilt("Always Unknown."),
		"status.sandboxSummary":                                   notBuilt("Always empty."),
	},
	"ChoCluster": {
		"spec.cloudProvider":               partly("Says where the buckets for logs and metrics are. chorister doesn't make them."),
		"spec.clusters":                    partly("Production in a second cluster doesn't work together with the rules that protect it."),
		"spec.controllerRevision":          partly("Other controllers leave namespaces alone, but nobody starts one."),
		"spec.externalSecretBackend":       notBuilt("Passwords are kept in Kubernetes Secrets."),
		"spec.revisions":                   notBuilt("Nobody starts another controller."),
		"spec.finops.rates.postgresSmall":  notBuilt("A database costs what its CPU, memory and storage cost."),
		"spec.finops.rates.postgresMedium": notBuilt("As above."),
		"spec.finops.rates.postgresLarge":  notBuilt("As above."),
		"status.phase":                     partly("chorister's objects are applied and what it needs is there. Whether the monitoring runs is in the message of `Ready`."),
		"status.clusterConnectivity":       partly("Whether the kubeconfig can be read, not whether the cluster answers."),
		"status.cisBenchmark":              notBuilt("kube-bench is scheduled, and nobody collects its results."),
	},
	"ChoDatabase": {
		"spec.size":        partly("`small`, `medium` and `large`. Any other name gets the one of `small`."),
		"spec.ha":          partly("Starts a second instance on another node. What was written in the last moment before a crash can be lost."),
		"spec.resources":   notBuilt("The size decides."),
		"status.instances": partly("How many were asked for, not how many run."),
	},
	"ChoCompute": {
		"spec.port":        partly("Not for jobs."),
		"spec.replicas":    partly("Not for jobs."),
		"spec.autoscaling": partly("Makes an autoscaler. That one needs the metrics server and `resources`, which nobody checks. It wasn't tried on a real cluster."),
		"spec.size":        notBuilt("Only `resources` counts."),
		"spec.gpu":         partly("Not for jobs."),
		"spec.gpu.memory":  notBuilt("Any GPU of the type will do."),
	},
	"ChoCache": {
		"spec.size":     partly("`small`, `medium` and `large`. Any other name gets the one of `small`."),
		"spec.replicas": partly("More than one start, each with its own data. None is a copy of another."),
		"spec.ha":       notBuilt("Each instance has its own data. None is a copy of another."),
	},
	"ChoQueue": {
		"spec.type":                partly("`nats` works. A `streaming` queue doesn't exist yet, and `Ready` is False for it."),
		"spec.size":                partly("`small`, `medium` and `large`. Any other name gets the one of `small`."),
		"spec.jetStream.maxBytes":  partly("Limits only streams in memory, not those on disk, and no higher than 60% of the memory limit."),
		"spec.jetStream.retention": partly("Only `limits`. Otherwise whoever creates a stream decides."),
		"spec.jetStream.maxAge":    notBuilt("Whoever creates a stream decides."),
	},
	"ChoStorage": {
		"spec.variant":                partly("`block` works. `file` gets the same volume as `block`. For `object`, a bucket, nothing is made, and `Ready` is False."),
		"spec.objectBackend":          notBuilt("chorister only writes down that a bucket is wanted."),
		"spec.size":                   partly("An edit of a volume that is there does nothing."),
		"status.ready":                partly("Kubernetes was asked for the volume. That doesn't say that it is there."),
		"status.endpoint":             notBuilt("Always empty."),
		"status.bucketName":           notBuilt("Always empty."),
		"status.credentialsSecretRef": notBuilt("Always empty."),
	},
	"ChoNetwork": {
		"spec.ingress.auth.jwt":        notBuilt("Nobody checks a login. You have to name one unless every path has `auth: none`. A path that asks for it stays closed: see [Publish a path](../publish-to-the-internet.md)."),
		"spec.ingress.routes[].auth":   partly("Only paths with `none` are published."),
		"spec.ingress.routes[].claims": notBuilt("Such a path stays closed."),
		"spec.ingress.routes[].hmac":   notBuilt("Such a path stays closed."),
	},
	"ChoSandbox": {
		"status.estimatedMonthlyCost": partly("What the components ask for, with their volumes. 0.00 without rates, and empty if it can't be calculated. A ChoCompute without `resources` counts as nothing."),
	},
	"ChoDomainMembership": {
		"spec.source":    partly("Written down. It changes nothing."),
		"spec.oidcGroup": notBuilt("Nobody looks whether the person is still in the group."),
	},
	"ChoPromotionRequest": {
		"spec.diff":                 partly("Kept as the requester wrote it, not checked. What approvers see is in the status."),
		"spec.externalRef":          partly("Kept as the requester wrote it, not checked."),
		"spec.compiledWithRevision": partly("Kept as the requester wrote it, not checked."),
	},
}

// cell makes a text fit into a table of Markdown.
func cell(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	return strings.NewReplacer("<", `\<`, "|", `\|`, "*", `\*`).Replace(text)
}

func typeOf(p apiextensionsv1.JSONSchemaProps) string {
	switch {
	case p.XIntOrString:
		return "quantity"
	case p.Type == "array" && p.Items != nil:
		return "list of " + typeOf(*p.Items.Schema)
	case p.Type == "object" && p.AdditionalProperties != nil && p.AdditionalProperties.Schema != nil:
		return "map of " + typeOf(*p.AdditionalProperties.Schema)
	case p.Format == "date-time":
		return "time"
	}
	return p.Type
}

// limits says what a value has to be like.
func limits(p apiextensionsv1.JSONSchemaProps) string {
	var all []string
	if p.Default != nil {
		all = append(all, "Default: `"+string(p.Default.Raw)+"`")
	}
	if len(p.Enum) > 0 {
		one := make([]string, 0, len(p.Enum))
		for _, value := range p.Enum {
			one = append(one, "`"+strings.Trim(string(value.Raw), `"`)+"`")
		}
		all = append(all, "One of "+strings.Join(one, ", "))
	}
	if p.Minimum != nil && *p.Minimum > math.MinInt32 { // the schemas name the bounds of the type itself, too
		all = append(all, fmt.Sprintf("At least %g", *p.Minimum))
	}
	if p.Maximum != nil && *p.Maximum < math.MaxInt32 {
		all = append(all, fmt.Sprintf("At most %g", *p.Maximum))
	}
	for _, rule := range p.XValidations {
		if rule.Message != "" {
			all = append(all, strings.ToUpper(rule.Message[:1])+rule.Message[1:])
		}
	}
	return cell(strings.Join(all, ". "))
}

// renderFields writes the page about all fields, and returns the ones without a description and the notes that fit none.
func renderFields(t *testing.T) (page string, silent, lost []string) {
	t.Helper()
	var out strings.Builder
	out.WriteString(`<!-- Made by "make docs" from api/v1alpha1 and config/reference_test.go. Change those, not this page. -->

# All fields

Everything that you can write in a file for chorister, and what chorister writes back. Look here for one field. To learn how the parts fit together, begin with [What you write](../what-you-write.md).

**Not everything works yet.** Where a field does less than its description says, the last column has **Partly** or **Not built** and what is so today. A field without such a word works. If you set one that isn't built, chorister takes it and says so in the condition ` + "`SpecEnforced`" + ` of the object, and the check ` + "`spec-enforced`" + ` of the compliance report is ` + "`Unknown`" + `. For a login of a ChoNetwork the condition is ` + "`JWTEnforced`" + `, and for a ChoCluster there is no check.

**How to read the names.** ` + "`spec.domains[].name`" + ` is the ` + "`name`" + ` of each entry in the list ` + "`domains`" + `. A star behind the name means that you have to give it. ` + "`spec.application` and `spec.domain`" + ` of what developers write are filled in by ` + "`chorister apply`" + `. Under ` + "`status`" + ` chorister writes how things are. You never write that yourself. Here are only its main parts: ` + "`kubectl explain chocompute.status --recursive`" + ` shows the rest.

`)
	for _, kind := range kinds {
		fmt.Fprintf(&out, "- [%s](#%s)\n", kind.name, strings.ToLower(kind.name))
	}
	files, err := filepath.Glob("crd/bases/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	crds := map[string]*apiextensionsv1.CustomResourceDefinition{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		crd := &apiextensionsv1.CustomResourceDefinition{}
		if err := yaml.Unmarshal(data, crd); err != nil {
			t.Fatal(err)
		}
		crds[crd.Spec.Names.Kind] = crd
	}
	if len(crds) != len(kinds) {
		t.Errorf("there are %d kinds, and %d in the list of this test", len(crds), len(kinds))
	}
	for _, kind := range kinds {
		crd := crds[kind.name]
		if crd == nil {
			t.Fatalf("there is no kind %s", kind.name)
		}
		fmt.Fprintf(&out, "\n## %s\n\n%s\n", kind.name, kind.about)
		seen := map[string]bool{}
		root := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties
		for _, part := range []string{"spec", "status"} {
			if len(root[part].Properties) == 0 {
				continue
			}
			fmt.Fprintf(&out, "\n**%s**\n\n| Field | Type | What it is |\n|---|---|---|\n", part)
			var each func(path string, p apiextensionsv1.JSONSchemaProps)
			each = func(path string, p apiextensionsv1.JSONSchemaProps) {
				names := make([]string, 0, len(p.Properties))
				for name := range p.Properties {
					names = append(names, name)
				}
				slices.Sort(names)
				for _, name := range names {
					field, at, star := p.Properties[name], path+"."+name, ""
					seen[at] = true
					if part == "spec" && slices.Contains(p.Required, name) {
						star = `\*`
					}
					about := cell(field.Description)
					if about == "" && part == "spec" {
						silent = append(silent, kind.name+" "+at)
					}
					if about != "" && !strings.HasSuffix(about, ".") {
						about += "."
					}
					if says := limits(field); says != "" {
						about += " " + says + "."
					}
					if n, ok := notes[kind.name][at]; ok {
						about += " **" + n.state + ".** " + n.text
					}
					fmt.Fprintf(&out, "| `%s`%s | %s | %s |\n", at, star, typeOf(field), strings.TrimSpace(about))
					if part == "status" { // What is further in is for chorister itself, and "kubectl explain" has it.
						continue
					}
					each(at, field)
					if field.Items != nil {
						each(at+"[]", *field.Items.Schema)
					}
					if more := field.AdditionalProperties; more != nil && more.Schema != nil {
						each(at+".<name>", *more.Schema)
					}
				}
			}
			each(part, root[part])
		}
		for at := range notes[kind.name] {
			if !seen[at] {
				lost = append(lost, kind.name+" "+at)
			}
		}
	}
	return out.String(), silent, lost
}

// The page about the fields says what the schemas say, and what is so today. "make docs" writes it.
func TestFieldReference(t *testing.T) {
	page, silent, lost := renderFields(t)
	for _, field := range silent {
		t.Errorf("%s has no description: write one above it in api/v1alpha1, then make manifests generate docs", field)
	}
	for _, field := range lost {
		t.Errorf("there is a note about %s, and no such field", field)
	}
	if strings.Contains(page, "2147483648") || strings.Contains(page, "2.147483648e+09") {
		t.Error("the page shows the smallest number of a type as if it were a limit")
	}
	if os.Getenv("UPDATE_DOCS") != "" {
		if err := os.WriteFile(fieldReference, []byte(page), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	saved, err := os.ReadFile(fieldReference)
	if err != nil {
		t.Fatalf("%v. Run: make docs", err)
	}
	if string(saved) != page {
		is, want := strings.Split(string(saved), "\n"), strings.Split(page, "\n")
		i := 0
		for i < len(is) && i < len(want) && is[i] == want[i] {
			i++
		}
		t.Errorf("docs/reference/fields.md is out of date from line %d on. Run: make docs", i+1)
	}
}

// What chorister calls not enforced in the condition SpecEnforced, the page doesn't call working.
func TestPlaceholdersAreInTheReference(t *testing.T) {
	source, err := os.ReadFile("../internal/placeholder/placeholder.go")
	if err != nil {
		t.Fatal(err)
	}
	noted := map[string]bool{}
	for _, fields := range notes {
		for at := range fields {
			noted[at] = true
		}
	}
	found := 0
	for _, name := range regexp.MustCompile(`"(spec(?:\.[A-Za-z]+)+)"`).FindAllStringSubmatch(string(source), -1) {
		found++
		if !noted[name[1]] {
			t.Errorf("internal/placeholder names %s, and no note in this test does", name[1])
		}
	}
	for _, name := range regexp.MustCompile(`field\+"(\.[A-Za-z]+)"`).FindAllStringSubmatch(string(source), -1) {
		found++
		known := false
		for at := range noted { // A note about sandbox is about its budget, too.
			known = known || strings.HasSuffix(at, name[1]) || strings.HasSuffix(at, ".sandbox") && strings.Contains(".budget.maxIdleDays", name[1])
		}
		if !known {
			t.Errorf("internal/placeholder names a field that ends with %s, and no note in this test does", name[1])
		}
	}
	if found < 20 {
		t.Errorf("found only %d fields in internal/placeholder: does this test still see them?", found)
	}
}

// A description that says "Not enforced yet" outlives the day the field begins to work: chorister's own list doesn't.
func TestWhatIsEnforcedDoesNotSayOtherwise(t *testing.T) {
	source, err := os.ReadFile("../internal/placeholder/placeholder.go")
	if err != nil {
		t.Fatal(err)
	}
	page, _, _ := renderFields(t)
	found := regexp.MustCompile("(?m)^\\| `spec[^`]*\\.([A-Za-z]+)`.*Not enforced yet").FindAllStringSubmatch(page, -1)
	if len(found) == 0 {
		t.Fatal("no field says that it isn't enforced")
	}
	for _, field := range found {
		if !strings.Contains(string(source), "."+field[1]+`"`) {
			t.Errorf("the description of %s says \"Not enforced yet\", and internal/placeholder doesn't name it", field[1])
		}
	}
}
