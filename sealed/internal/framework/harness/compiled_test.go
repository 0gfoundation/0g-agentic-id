package harness

import (
	"slices"
	"strings"
	"testing"
)

func TestEnviron_NamesTheCompiledCodeOnlyWhereThereIsSome(t *testing.T) {
	const at = "NODE_COMPILE_CACHE=/opt/0g-harness-cache/x"
	if env := (bridgeEnv{token: "tok", compiled: "/opt/0g-harness-cache/x"}).environ(); !slices.Contains(env, at) {
		t.Fatalf("%v", env)
	}
	for _, kv := range (bridgeEnv{token: "tok"}).environ() {
		if strings.HasPrefix(kv, "NODE_COMPILE_CACHE") {
			t.Fatal(kv)
		}
	}
}
