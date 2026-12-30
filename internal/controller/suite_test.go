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
	"context"
	"os"
	"path/filepath"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"golang.org/x/sync/errgroup"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/test/clickhouseserver"
	"github.com/uncycler/external-databases-operator/test/elasticsearchserver"
	"github.com/uncycler/external-databases-operator/test/mongoserver"
	"github.com/uncycler/external-databases-operator/test/mysqlserver"
	"github.com/uncycler/external-databases-operator/test/opensearchserver"
	"github.com/uncycler/external-databases-operator/test/pgserver"
	"github.com/uncycler/external-databases-operator/test/redisserver"
	"github.com/uncycler/external-databases-operator/test/sqlserver"
	// +kubebuilder:scaffold:imports
)

// These tests use Ginkgo (BDD-style Go testing framework). Refer to
// http://onsi.github.io/ginkgo/ to learn more about Ginkgo.

var (
	ctx       context.Context
	cancel    context.CancelFunc
	testEnv   *envtest.Environment
	cfg       *rest.Config
	k8sClient client.Client
	pg        *pgserver.Server
	my        *mysqlserver.Server
	maria     *mysqlserver.Server

	redisServer, valkeyServer *redisserver.Server
	searchServer              *opensearchserver.Server
	mongoServer               *mongoserver.Server
	sqlServer                 *sqlserver.Server
	clickHouse                *clickhouseserver.Server
	elasticServer             *elasticsearchserver.Server
)

func TestControllers(t *testing.T) {
	RegisterFailHandler(Fail)

	RunSpecs(t, "Controller Suite")
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))

	ctx, cancel = context.WithCancel(context.TODO())

	var err error
	err = externaldatabasesv1alpha1.AddToScheme(scheme.Scheme)
	Expect(err).NotTo(HaveOccurred())

	// +kubebuilder:scaffold:scheme

	By("starting the database servers")
	servers, serversCtx := errgroup.WithContext(ctx)
	servers.Go(func() (err error) { pg, err = pgserver.Start(serversCtx, "18"); return err })
	servers.Go(func() (err error) { my, err = mysqlserver.Start(serversCtx, "mysql:8.4"); return err })
	servers.Go(func() (err error) { maria, err = mysqlserver.Start(serversCtx, "mariadb:11.4"); return err })
	servers.Go(func() (err error) { redisServer, err = redisserver.Start(serversCtx, "redis:8.12"); return err })
	servers.Go(func() (err error) { valkeyServer, err = redisserver.Start(serversCtx, "valkey/valkey:9.2"); return err })
	servers.Go(func() (err error) { searchServer, err = opensearchserver.Start(serversCtx, "3"); return err })
	servers.Go(func() (err error) { mongoServer, err = mongoserver.Start(serversCtx, "mongo:7.0"); return err })
	servers.Go(func() (err error) { sqlServer, err = sqlserver.Start(serversCtx, "2022"); return err })
	servers.Go(func() (err error) { clickHouse, err = clickhouseserver.Start(serversCtx, "26.8"); return err })
	servers.Go(func() (err error) {
		elasticServer, err = elasticsearchserver.Start(serversCtx, "9.6.0", elasticsearchserver.Trial)
		return err
	})
	Expect(servers.Wait()).To(Succeed())

	By("bootstrapping test environment")
	testEnv = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}

	// Retrieve the first found binary directory to allow running tests from IDEs
	if getFirstFoundEnvTestBinaryDir() != "" {
		testEnv.BinaryAssetsDirectory = getFirstFoundEnvTestBinaryDir()
	}

	// cfg is defined in this file globally.
	cfg, err = testEnv.Start()
	Expect(err).NotTo(HaveOccurred())
	Expect(cfg).NotTo(BeNil())

	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
	Expect(err).NotTo(HaveOccurred())
	Expect(k8sClient).NotTo(BeNil())
})

var _ = AfterSuite(func() {
	By("tearing down the test environment")
	cancel()
	if pg != nil {
		Expect(pg.Stop()).To(Succeed())
	}
	for _, server := range []*mysqlserver.Server{my, maria} {
		if server != nil {
			Expect(server.Stop()).To(Succeed())
		}
	}
	for _, server := range []*redisserver.Server{redisServer, valkeyServer} {
		if server != nil {
			Expect(server.Stop()).To(Succeed())
		}
	}
	if searchServer != nil {
		Expect(searchServer.Stop()).To(Succeed())
	}
	if mongoServer != nil {
		Expect(mongoServer.Stop()).To(Succeed())
	}
	if elasticServer != nil {
		Expect(elasticServer.Stop()).To(Succeed())
	}
	if clickHouse != nil {
		Expect(clickHouse.Stop()).To(Succeed())
	}
	if sqlServer != nil {
		Expect(sqlServer.Stop()).To(Succeed())
	}
	if testEnv != nil {
		Expect(testEnv.Stop()).To(Succeed())
	}
})

// getFirstFoundEnvTestBinaryDir locates the first binary in the specified path.
// ENVTEST-based tests depend on specific binaries, usually located in paths set by
// controller-runtime. When running tests directly (e.g., via an IDE) without using
// Makefile targets, the 'BinaryAssetsDirectory' must be explicitly configured.
//
// This function streamlines the process by finding the required binaries, similar to
// setting the 'KUBEBUILDER_ASSETS' environment variable. To ensure the binaries are
// properly set up, run 'make setup-envtest' beforehand.
func getFirstFoundEnvTestBinaryDir() string {
	basePath := filepath.Join("..", "..", "bin", "k8s")
	entries, err := os.ReadDir(basePath)
	if err != nil {
		logf.Log.Error(err, "Failed to read directory", "path", basePath)
		return ""
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return filepath.Join(basePath, entry.Name())
		}
	}
	return ""
}
