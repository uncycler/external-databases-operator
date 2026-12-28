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

package naming

import (
	"strings"
	"testing"
)

func TestShorten(t *testing.T) {
	exact := strings.Repeat("a", 63)
	if got := Shorten(exact, 63); got != exact {
		t.Errorf("a name at the limit changed to %q", got)
	}
	one, two := Shorten(exact+"-one", 63), Shorten(exact+"-two", 63)
	if len(one) != 63 || len(two) != 63 {
		t.Errorf("got lengths %d and %d, want 63", len(one), len(two))
	}
	if one == two {
		t.Error("different names were shortened to the same name")
	}
	if one != Shorten(exact+"-one", 63) {
		t.Error("the result is not stable")
	}
}
