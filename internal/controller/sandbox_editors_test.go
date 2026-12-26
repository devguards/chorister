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
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// A cache gets the changes of each kind by itself, so the ChoNetworks in it can be older than the sandbox.
var _ = Describe("Who changed a ChoNetwork of a sandbox", func() {
	var (
		sandbox      *choristerv1alpha1.ChoSandbox
		cached, live *choristerv1alpha1.ChoNetwork
		log          *audit.MemoryLogger
	)
	BeforeEach(func() {
		log = &audit.MemoryLogger{}
		name := fmt.Sprintf("cached%d", time.Now().UnixNano())
		sandbox = &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "x", Owner: "ada@x"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		live = &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: name, Domain: "api"}}
		Expect(k8sClient.Create(ctx, live)).To(Succeed())
		live.Status.Audited = &choristerv1alpha1.AuditedState{Generation: 1}
		Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())
		cached = live.DeepCopy()
		cached.UID = "the one before"
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, live))).To(Succeed())
			Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
		})
	})
	check := func() []audit.Event {
		GinkgoHelper()
		sealEditors(sandbox)
		Expect(k8sClient.Status().Update(ctx, sandbox)).To(Succeed())
		r := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		Expect(r.checkEditors(ctx, sandbox, "default", k8sClient, promotionContent{{kind: "ChoNetwork", object: cached}})).To(Succeed())
		return log.GetEvents()
	}

	It("is known when the cache still has the one before", func() {
		noteComponent(sandbox, networkPrefix+live.Name, *networkRecord(live, *live.Status.Audited))
		Expect(check()).To(BeEmpty())
	})

	It("is known when the cache still has one that is gone", func() {
		Expect(k8sClient.Delete(ctx, live)).To(Succeed())
		Expect(check()).To(BeEmpty())
	})

	It("is not known when the API server has one that the sandbox knows nothing of", func() {
		Expect(check()).To(ConsistOf(HaveField("Action", actionEditorsRefused)))
	})

	It("is not known when it is gone and the sandbox doesn't have its end", func() {
		noteComponent(sandbox, networkPrefix+live.Name, *networkRecord(live, *live.Status.Audited))
		Expect(k8sClient.Delete(ctx, live)).To(Succeed())
		Expect(check()).To(ConsistOf(HaveField("Action", actionEditorsRefused)))
	})
})
