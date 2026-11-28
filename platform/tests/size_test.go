package tests

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Helpers every tool once wrote for itself; a second copy is how they spread.
var sharedHelpers = map[string]string{
	"limited":  "platform.TooMany",
	"sentence": "platform.Sentence",
}

const (
	budgetFile = "testdata/size_budget.txt"
	allowFile  = "testdata/duplicate_allow.txt"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

// walk visits files under root/sub, skipping hidden dirs and testdata.
func walk(t *testing.T, root, sub string, visit func(rel string, d fs.DirEntry)) {
	t.Helper()
	err := filepath.WalkDir(filepath.Join(root, sub), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != filepath.Join(root, sub) && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		rel, _ := filepath.Rel(root, path)
		visit(filepath.ToSlash(rel), d)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func declName(d ast.Decl) string {
	if f, ok := d.(*ast.FuncDecl); ok {
		return f.Name.Name
	}
	return ""
}

func isProdGo(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

func TestNoDuplicateHelpers(t *testing.T) {
	root := repoRoot(t)
	allowed := map[string]bool{}
	for _, l := range readLines(t, allowFile) {
		allowed[l] = false
	}
	fset := token.NewFileSet()
	walk(t, root, "tools", func(rel string, d fs.DirEntry) {
		if d.IsDir() || !isProdGo(d.Name()) || strings.HasPrefix(rel, "tools/mcptools/") || strings.Contains(rel, "/tests/") {
			return
		}
		f, err := parser.ParseFile(fset, filepath.Join(root, rel), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			name := declName(decl)
			use, banned := sharedHelpers[name]
			if !banned {
				continue
			}
			key := rel + " " + name
			if _, ok := allowed[key]; ok {
				allowed[key] = true
				continue
			}
			t.Errorf("%s defines %s; use %s", rel, name, use)
		}
	})
	for key, seen := range allowed {
		if !seen {
			t.Errorf("%s lists %q, which no longer exists; delete the line", allowFile, key)
		}
	}
}

// TestSizeBudgets caps production Go bytes per package and Markdown bytes per docs folder.
// UPDATE_BUDGETS=1 rewrites every budget to the current size plus headroom; review the diff.
func TestSizeBudgets(t *testing.T) {
	root := repoRoot(t)
	sizes := measure(t, root)
	if os.Getenv("UPDATE_BUDGETS") != "" {
		writeBudgets(t, sizes)
		return
	}
	budgets := map[string]int64{}
	for _, l := range readLines(t, budgetFile) {
		path, n, ok := strings.Cut(l, " ")
		v, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		if !ok || err != nil {
			t.Fatalf("%s: bad line %q, want \"<path> <bytes>\"", budgetFile, l)
		}
		budgets[path] = v
	}
	for path, size := range sizes {
		budget, ok := budgets[path]
		switch {
		case !ok:
			t.Errorf("%s (%d bytes) has no budget; add \"%s %d\" to %s", path, size, path, headroom(size), budgetFile)
		case size > budget:
			t.Errorf("%s is %d bytes, over its budget of %d; shrink it, or raise the budget with a reason in the PR", path, size, budget)
		}
	}
	for path := range budgets {
		if _, ok := sizes[path]; !ok {
			t.Errorf("%s budgets %s, which no longer exists; delete the line", budgetFile, path)
		}
	}
}

func measure(t *testing.T, root string) map[string]int64 {
	t.Helper()
	sizes := map[string]int64{}
	add := func(key, rel string) {
		info, err := os.Stat(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		sizes[key] += info.Size()
	}
	walk(t, root, ".", func(rel string, d fs.DirEntry) {
		if !d.IsDir() && isProdGo(d.Name()) && !strings.Contains(rel, "/tests/") {
			add(filepath.ToSlash(filepath.Dir(rel)), rel)
		}
	})
	for _, docs := range docDirs(t, root) {
		walk(t, root, docs, func(rel string, d fs.DirEntry) {
			if !d.IsDir() && strings.HasSuffix(d.Name(), ".md") && !strings.HasPrefix(rel, "docs/designs/") {
				add(docs, rel)
			}
		})
	}
	return sizes
}

func docDirs(t *testing.T, root string) []string {
	t.Helper()
	dirs := []string{"docs"}
	matches, err := filepath.Glob(filepath.Join(root, "tools", "*", "docs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range matches {
		rel, _ := filepath.Rel(root, m)
		dirs = append(dirs, filepath.ToSlash(rel))
	}
	return dirs
}

// headroom is 5% (at least 2 KiB) above size, rounded up to the next KiB.
func headroom(size int64) int64 {
	return (max(size*105/100, size+2048) + 1023) / 1024 * 1024
}

func writeBudgets(t *testing.T, sizes map[string]int64) {
	t.Helper()
	paths := make([]string, 0, len(sizes))
	for p := range sizes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var b strings.Builder
	b.WriteString("# <path> <max bytes>: production Go per package, Markdown per docs folder.\n")
	for _, p := range paths {
		fmt.Fprintf(&b, "%s %d\n", p, headroom(sizes[p]))
	}
	if err := os.WriteFile(budgetFile, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

var (
	codeRef  = regexp.MustCompile("`([^`\\s]+\\.(?:go|md|html))`")
	linkRef  = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	codeSpan = regexp.MustCompile("`[^`]*`")
)

// TestDocReferences fails on a doc naming a file that is gone.
// A path with a slash is from the repo root, the doc's tool or the doc's folder; a bare name may live anywhere in its tool.
func TestDocReferences(t *testing.T) {
	root := repoRoot(t)
	for _, docs := range docDirs(t, root) {
		walk(t, root, docs, func(rel string, d fs.DirEntry) {
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".md") || strings.HasPrefix(rel, "docs/designs/") {
				return
			}
			body, err := os.ReadFile(filepath.Join(root, rel))
			if err != nil {
				t.Fatal(err)
			}
			for i, line := range strings.Split(string(body), "\n") {
				for _, m := range codeRef.FindAllStringSubmatch(line, -1) {
					if ref := m[1]; !skipRef(ref) && !codeRefExists(root, rel, ref) {
						t.Errorf("%s:%d names `%s`, which does not exist", rel, i+1, ref)
					}
				}
				for _, m := range linkRef.FindAllStringSubmatch(codeSpan.ReplaceAllString(line, ""), -1) {
					ref, _, _ := strings.Cut(m[1], "#")
					if ref == "" || strings.Contains(ref, ":") {
						continue
					}
					if _, err := os.Stat(filepath.Join(root, filepath.Dir(rel), ref)); err != nil {
						t.Errorf("%s:%d links %s, which does not exist", rel, i+1, ref)
					}
				}
			}
		})
	}
}

func skipRef(ref string) bool {
	return strings.ContainsAny(ref, "*<>{}$") || strings.HasPrefix(ref, "/") || strings.Contains(ref, "://")
}

func codeRefExists(root, doc, ref string) bool {
	owner := root
	if parts := strings.Split(doc, "/"); parts[0] == "tools" {
		owner = filepath.Join(root, parts[0], parts[1])
	}
	if strings.Contains(ref, "/") {
		for _, base := range []string{root, owner, filepath.Join(root, filepath.Dir(doc))} {
			if _, err := os.Stat(filepath.Join(base, ref)); err == nil {
				return true
			}
		}
		return false
	}
	if _, err := os.Stat(filepath.Join(root, filepath.Dir(doc), ref)); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(root, ref)); err == nil {
		return true
	}
	found := false
	_ = filepath.WalkDir(owner, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == ref {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}
