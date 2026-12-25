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

package compiler

import (
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

func TestAddressOfABucket(t *testing.T) {
	for endpoint, want := range map[string]*BucketAddress{
		"https://s3.example.com":           {Host: "s3.example.com", Port: 443},
		"https://s3.example.com:8443":      {Host: "s3.example.com", Port: 8443},
		"http://minio.store.svc:9000":      {Host: "minio.store.svc", Port: 9000, Service: "minio", Namespace: "store"},
		"http://minio.store.svc.corp.test": {Host: "minio.store.svc.corp.test", Port: 80, Service: "minio", Namespace: "store"},
		"http://s3.example.com":            nil, // Anybody on the way could read the backups.
		"https://10.0.0.1":                 nil,
		"https://nas":                      nil,
		"https://s3.example.com:0":         nil,
		"https://s3.example.com:70000":     nil,
	} {
		got, err := AddressOf(endpoint)
		if (err == nil) != (want != nil) || want != nil && !reflect.DeepEqual(got, *want) {
			t.Errorf("%s: got %+v, %v", endpoint, got, err)
		}
	}
}

func TestTheWayToABucketInTheClusterLeadsToItsPods(t *testing.T) {
	if err := choristerv1alpha1.AddToScheme(scheme.Scheme); err != nil {
		t.Fatal(err)
	}
	about := metav1.ObjectMeta{Namespace: "store", Name: "minio"}
	service := func(target intstr.IntOrString) client.Object {
		return &corev1.Service{ObjectMeta: about, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "minio"},
			Ports: []corev1.ServicePort{{Name: "console", Port: 9001, TargetPort: intstr.FromInt32(9001)}, {Name: "api", Port: 80, TargetPort: target}}}}
	}
	ends := &corev1.Endpoints{ObjectMeta: about, Subsets: []corev1.EndpointSubset{{Ports: []corev1.EndpointPort{{Name: "api", Port: 9000}}}}} //nolint:staticcheck // One object with all ports.
	for name, tt := range map[string]struct {
		there []client.Object
		port  int
	}{
		"a number":                   {[]client.Object{service(intstr.FromInt32(9090))}, 9090},
		"a name":                     {[]client.Object{service(intstr.FromString("http")), ends}, 9000},
		"a name that nobody has":     {[]client.Object{service(intstr.FromString("http"))}, 0},
		"a Service that isn't there": {nil, 0},
	} {
		c := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(append(tt.there, &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
			Spec: choristerv1alpha1.ChoClusterSpec{DatabaseBackups: &choristerv1alpha1.DatabaseBackupsSpec{Endpoint: "http://minio.store.svc"}}})...).Build()
		got, err := bucketAddress(t.Context(), c)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if tt.port == 0 && got != nil || tt.port != 0 && (got == nil || got.Port != tt.port || got.Pods["app"] != "minio") {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}
