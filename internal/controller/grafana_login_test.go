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

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

var _ = Describe("The login of Grafana", func() {
	const (
		kubectl = client.FieldOwner("kubectl-edit")
		hidden  = "madeup-Pa55"
	)
	var (
		ctx     = context.Background()
		cluster *choristerv1alpha1.ChoCluster
		log     *switchLogger
		r       *ChoClusterReconciler
		login   *corev1.Secret
	)
	read := func() {
		GinkgoHelper()
		fresh := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(login), fresh)).To(Succeed())
		login = fresh
	}
	// look returns what the log has about the login after two rounds, and holds that a third one changes nothing.
	look := func() (found []audit.Event) {
		GinkgoHelper()
		before := string(login.Data["password"])
		for range 2 {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
			Expect(err).NotTo(HaveOccurred())
		}
		read()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		facts, version := slices.Clone(cluster.Status.Audited.Facts), login.ResourceVersion
		aPast()
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
		Expect(err).NotTo(HaveOccurred())
		read()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		Expect(cluster.Status.Audited.Facts).To(Equal(facts))
		Expect(login.ResourceVersion).To(Equal(version), "Grafana starts again with each version")
		for _, e := range log.GetEvents() {
			if strings.Contains(e.Details["changed"], "Secret "+login.Namespace+"/"+grafanaLoginSecret) {
				Expect(e.Actor).To(Equal(auditActorUnknown))
				found = append(found, e)
			}
		}
		log.Events = nil
		all, err := json.Marshal([]any{cluster, found})
		Expect(err).NotTo(HaveOccurred())
		for _, password := range []string{before, string(login.Data["password"]), hidden} {
			Expect(password == "" || !strings.Contains(string(all), password)).To(BeTrue(), "no password is on record")
		}
		return found
	}
	write := func(as client.FieldOwner, change func(*corev1.Secret)) {
		GinkgoHelper()
		read()
		change(login)
		Expect(k8sClient.Update(ctx, login, as)).To(Succeed())
	}
	const wasChanged = " was changed. "
	about := func(then string) string {
		return "Secret " + login.Namespace + "/" + grafanaLoginSecret + wasChanged + then
	}
	const kept = "Grafana starts again with the password that is there now. chorister leaves it, because it keeps no copy of its own"
	BeforeEach(func() {
		namespace := fmt.Sprintf("grafana%d", time.Now().UnixNano())
		cluster = &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: namespace}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		log = &switchLogger{}
		r = &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		login = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: grafanaLoginSecret}}
		Expect(look()).To(BeEmpty(), "chorister made it itself")
		Expect(login.Data["password"]).NotTo(BeEmpty())
	})

	It("is on record with who wrote another password there, and that one stays", func() {
		write(kubectl, func(s *corev1.Secret) { s.Data["password"] = []byte(hidden) })
		at := lastWrite(login).Time.UTC().Format(time.RFC3339)
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Action).To(Equal(actionPutRight))
		Expect(found[0].Details).To(And(HaveKeyWithValue("changed", about(kept)), HaveKeyWithValue("client", "kubectl-edit at "+at), HaveKeyWithValue("from", at),
			HaveKeyWithValue("altered.Secret.grafana-login", "data[password]"), HaveKeyWithValue("values.Secret.grafana-login", Equal(`[{"field":"data[password]","is":"\"***\" (another value, but not shown)","was":"\"***\""}]`))))
		Expect(login.Data).To(HaveKeyWithValue("password", []byte(hidden)))

		By("somebody who takes the name of chorister's program")
		aPast()
		write(client.FieldOwner(ourName()), func(s *corev1.Secret) { s.Data["password"] = []byte(hidden + "2") })
		found = look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Details["client"]).To(HavePrefix("somebody " + underOurName))

		By("a name that somebody changes and changes back")
		write("mallory", func(s *corev1.Secret) { s.Data["username"] = []byte("mallory") })
		write("mallory", func(s *corev1.Secret) { s.Data["username"] = []byte("admin") })
		found = look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Details).To(And(HaveKeyWithValue("client", HavePrefix("mallory at ")), HaveKeyWithValue("values.Secret.grafana-login", Not(ContainSubstring("another value")))))

		By("and nobody because of a note of their own")
		write("innocent", func(s *corev1.Secret) { s.Labels["team"], s.Annotations = "a", map[string]string{"cost": "b"} })
		Expect(look()).To(BeEmpty())
	})

	It("is put right but for the password, and is on record for that", func() {
		password := login.Data["password"]
		write(kubectl, func(s *corev1.Secret) {
			s.Data["username"], s.Data["extra"] = []byte("mallory"), []byte("x")
			delete(s.Labels, clusterLabelComponent)
			s.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "trap", UID: "u-1"}}
		})
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Details).To(And(HaveKeyWithValue("changed", about("chorister puts the rest right")), HaveKeyWithValue("client", ContainSubstring("kubectl-edit at ")),
			HaveKeyWithValue("altered.Secret.grafana-login", And(ContainSubstring("data[username]"), ContainSubstring("data[extra]"), ContainSubstring("metadata.labels["+clusterLabelComponent+"]"), ContainSubstring(ownersPath)))))
		Expect(login.Data).To(Equal(map[string][]byte{"username": []byte("admin"), "password": password}))
		Expect(login.Labels).To(HaveKeyWithValue(clusterLabelComponent, "grafana"))
		Expect(login.OwnerReferences).To(BeEmpty())

		By("without any password")
		write(kubectl, func(s *corev1.Secret) { delete(s.Data, "password") })
		found = look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Details["changed"]).To(Equal(about("chorister makes another password and starts Grafana again")))
		Expect(login.Data["password"]).NotTo(Or(BeEmpty(), Equal(password)))

		By("one that nobody can change any more")
		write(kubectl, func(s *corev1.Secret) { s.Data["username"], s.Immutable = []byte("mallory"), ptr.To(true) })
		found = look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Details["changed"]).To(Equal(about("It says that nobody can change it, so chorister leaves what it says")))
	})

	It("accuses nobody after an update from a version that kept no record of how it left it, and still names who has another name", func() {
		forget := func() {
			GinkgoHelper()
			cluster.Status.Audited.Facts = slices.DeleteFunc(cluster.Status.Audited.Facts, func(f string) bool { return strings.HasPrefix(f, loginWrittenFact) })
			sealRecord(cluster)
			Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		}
		forget()
		write(client.FieldOwner(ourName()), func(s *corev1.Secret) { // as that version made it
			delete(s.Labels, clusterLabelComponent)
			s.ManagedFields = slices.DeleteFunc(s.ManagedFields, func(e metav1.ManagedFieldsEntry) bool { return e.Operation == metav1.ManagedFieldsOperationApply })
		})
		Expect(look()).To(BeEmpty())
		Expect(login.Labels).To(HaveKeyWithValue(clusterLabelComponent, "grafana"))
		forget()
		write(kubectl, func(s *corev1.Secret) { s.Data["password"] = []byte(hidden) })
		Expect(look()).To(ConsistOf(HaveField("Details", HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")))))
	})

	It("says for whose owner Kubernetes deleted it, and who made another one", func() {
		read()
		login.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "trap", UID: "u-1"}}
		Expect(k8sClient.Update(ctx, login, kubectl)).To(Succeed())
		at := lastWriteOf(login, func(n noteOfFields) bool { return n.entry.Manager == string(kubectl) }).Time.UTC().Format(time.RFC3339)
		Expect(k8sClient.Delete(ctx, login)).To(Succeed()) // as the garbage collector does
		seesDeletions.Delete(event.DeleteEvent{Object: login})
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Action).To(Equal("GrafanaLoginDeleted"))
		Expect(found[0].Details).To(And(HaveKeyWithValue("changed", HaveSuffix("was deleted. chorister makes another password and starts Grafana again")), HaveKeyWithValue("client", "kubectl-edit at "+at),
			HaveKeyWithValue("went", HavePrefix("It had an owner that somebody wrote there")), HaveKeyWithValue("values.Secret.grafana-login", ContainSubstring("trap"))))

		By("one that somebody puts there at once")
		Expect(k8sClient.Delete(ctx, login)).To(Succeed())
		seesDeletions.Delete(event.DeleteEvent{Object: login})
		login = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: login.Namespace, Name: login.Name}, Data: map[string][]byte{"username": []byte("admin"), "password": []byte(hidden)}}
		Expect(k8sClient.Create(ctx, login, client.FieldOwner("mallory"))).To(Succeed())
		found = look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Details).To(And(HaveKeyWithValue("changed", MatchRegexp(`was deleted\. Another one is there already, and who wrote it says to be mallory at \S+Z$`)),
			HaveKeyWithValue("went", HaveSuffix("So somebody deleted it who left no name")), Not(HaveKey("client"))))
		Expect(login.Data).To(HaveKeyWithValue("password", []byte(hidden)))
	})

	It("wakes chorister when somebody writes there", func() {
		other := login.DeepCopy()
		other.ResourceVersion = "1"
		Expect(grafanaLoginChanges.Update(event.UpdateEvent{ObjectOld: other, ObjectNew: login})).To(BeTrue())
		Expect(grafanaLoginChanges.Update(event.UpdateEvent{ObjectOld: login, ObjectNew: login})).To(BeFalse())
		Expect(grafanaLoginChanges.Delete(event.DeleteEvent{Object: login})).To(BeTrue())
		other.Name = "another"
		Expect(grafanaLoginChanges.Update(event.UpdateEvent{ObjectOld: login, ObjectNew: other})).To(BeFalse())
	})
})
