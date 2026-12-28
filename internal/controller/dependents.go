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
	"slices"

	"sigs.k8s.io/controller-runtime/pkg/client"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
)

func describe(kind string, obj client.Object) string {
	if obj.GetNamespace() == "" {
		return kind + " " + obj.GetName()
	}
	return kind + " " + obj.GetNamespace() + "/" + obj.GetName()
}

// serverDependents lists the databases and users on a server. A cluster-wide server can have some
// in every namespace, for which namespace must be empty.
func serverDependents(ctx context.Context, c client.Client, kind, namespace, name string) ([]string, error) {
	var found []string
	matches := func(ref externaldatabasesv1alpha1.ServerReference) bool {
		return ref.Kind == kind && ref.Name == name
	}

	if kind == kindClusterDatabaseServer {
		clusterDatabases := &externaldatabasesv1alpha1.ClusterDatabaseList{}
		if err := c.List(ctx, clusterDatabases); err != nil {
			return nil, err
		}
		for i := range clusterDatabases.Items {
			if clusterDatabases.Items[i].Spec.ServerRef.Name == name {
				found = append(found, describe(kindClusterDatabase, &clusterDatabases.Items[i]))
			}
		}
	}
	databases := &externaldatabasesv1alpha1.DatabaseList{}
	if err := c.List(ctx, databases, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	for i := range databases.Items {
		if matches(databases.Items[i].Spec.ServerRef) {
			found = append(found, describe(kindDatabase, &databases.Items[i]))
		}
	}
	users := &externaldatabasesv1alpha1.DatabaseUserList{}
	if err := c.List(ctx, users, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	for i := range users.Items {
		if matches(users.Items[i].Spec.ServerRef) {
			found = append(found, describe(kindDatabaseUser, &users.Items[i]))
		}
	}
	slices.Sort(found)
	return found, nil
}

// usesDatabase reports whether a user has permissions on a database.
func usesDatabase(user *externaldatabasesv1alpha1.DatabaseUser, kind, name string) bool {
	matches := func(ref externaldatabasesv1alpha1.DatabaseReference) bool {
		return ref.Kind == kind && ref.Name == name
	}
	if slices.ContainsFunc(user.Spec.Grants, func(g externaldatabasesv1alpha1.DatabaseGrant) bool {
		return matches(g.DatabaseRef)
	}) {
		return true
	}
	if user.Spec.MySQL != nil && slices.ContainsFunc(user.Spec.MySQL.Grants,
		func(g externaldatabasesv1alpha1.MySQLGrant) bool { return matches(g.DatabaseRef) }) {
		return true
	}
	return user.Spec.PostgreSQL != nil && slices.ContainsFunc(user.Spec.PostgreSQL.Grants,
		func(g externaldatabasesv1alpha1.PostgreSQLGrant) bool { return matches(g.DatabaseRef) })
}

// databaseDependents lists the users with permissions on a database.
func databaseDependents(ctx context.Context, c client.Client, kind, namespace, name string) ([]string, error) {
	users := &externaldatabasesv1alpha1.DatabaseUserList{}
	if err := c.List(ctx, users, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	var found []string
	for i := range users.Items {
		if usesDatabase(&users.Items[i], kind, name) {
			found = append(found, describe(kindDatabaseUser, &users.Items[i]))
		}
	}
	slices.Sort(found)
	return found, nil
}
