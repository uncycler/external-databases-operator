/*
Copyright 2026 The external-databases-operator Authors.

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
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	clientCAExpiry = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "external_databases_client_ca_expiry_timestamp_seconds",
		Help: "When the CA that signs client certificates expires.",
	})
	certificateExpiry = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "external_databases_user_certificate_expiry_timestamp_seconds",
		Help: "When the client certificate of a DatabaseUser expires.",
	}, []string{"namespace", "name"})
)

func init() {
	metrics.Registry.MustRegister(clientCAExpiry, certificateExpiry)
}
