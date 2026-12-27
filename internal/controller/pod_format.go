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
	"reflect"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// podFormat changes when another version of chorister looks at other fields of a pod, or writes them down in another
// way. The hashes of kindOfPod that it left on record then say nothing about whether a pod changed: that would put
// down to somebody what the update did. Nobody has to raise a number, because it is made of what kindOfPod makes of a pod with everything.
var podFormat = sync.OnceValue(formatOfPods)

func formatOfPods() string {
	pod := &corev1.Pod{}
	fill(reflect.ValueOf(pod).Elem())
	pod.Name = "x-0"
	pod.Labels = map[string]string{}
	for _, label := range policyLabels {
		pod.Labels[label] = "x"
	}
	pod.OwnerReferences = []metav1.OwnerReference{{Name: "x", Controller: new(bool)}}
	*pod.OwnerReferences[0].Controller = true
	if _, err := podContent(&pod.Spec, true); err != nil {
		panic(err) // The format would never change.
	}
	main := &pod.Spec.Containers[0]
	// What kindOfPod makes something of its own of: ports, the token of the account, and the name of the pod.
	main.Ports = append(main.Ports, corev1.ContainerPort{ContainerPort: 1}, corev1.ContainerPort{ContainerPort: 1, HostPort: 2})
	main.VolumeMounts = append(main.VolumeMounts, corev1.VolumeMount{Name: accountVolume + "x", MountPath: accountPath})
	main.Env = append(main.Env, corev1.EnvVar{Name: "x", Value: "http://x-0.x"})
	pod.Spec.Volumes = append(pod.Spec.Volumes,
		corev1.Volume{Name: accountVolume + "x", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{}}},
		corev1.Volume{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-x-0"}}},
		corev1.Volume{Name: "config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "x-0"}}}},
		corev1.Volume{Name: "secret", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "x-0"}}})
	return shortHash(kindOfNodePod(pod, false), kindOfNodePod(pod, true))[:8]
}

// fill puts something into each field, one item into each list.
func fill(v reflect.Value) {
	switch v.Type() {
	case reflect.TypeFor[resource.Quantity]():
		v.Set(reflect.ValueOf(resource.MustParse("1")))
		return
	case reflect.TypeFor[metav1.Time]():
		v.Set(reflect.ValueOf(metav1.NewTime(time.Unix(1, 0))))
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Field(i).CanSet() {
				fill(v.Field(i))
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.Map:
		key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(key)
		fill(value)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(key, value)
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint8:
		v.SetUint('1') // A byte of something that is JSON already.
	}
}
