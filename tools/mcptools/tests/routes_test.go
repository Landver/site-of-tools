package tests

import (
	"fmt"
	"sort"
	"testing"

	"github.com/Landver/site-of-tools/platform/goldentest"
)

// TestRoutesPinned: adding, removing or renaming any route shows up as a golden diff.
func TestRoutesPinned(t *testing.T) {
	var got []string
	for r := range restRoutes(t) {
		got = append(got, fmt.Sprintf("%s %s %s", r.Host, r.Method, r.Path))
	}
	sort.Strings(got)
	goldentest.JSON(t, "routes", got)
}
