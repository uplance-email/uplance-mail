package auth

import (
	"os"
	"testing"
)

// testHashCost keeps the many password hashes of these tests cheap; the
// tests of the production parameters switch back with useCost.
var testHashCost = HashCost{MemoryKiB: 1024, Time: 1}

func TestMain(m *testing.M) {
	SetHashCost(testHashCost)
	os.Exit(m.Run())
}

// useCost sets the hash cost for one (non-parallel) test.
func useCost(t *testing.T, c HashCost) {
	t.Helper()
	SetHashCost(c)
	t.Cleanup(func() { SetHashCost(testHashCost) })
}
