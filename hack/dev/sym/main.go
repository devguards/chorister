// Command sym shows Go code of this repository by name. See hack/dev/sym.sh.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	maxLines = 220 // of one definition
	maxUses  = 60
	maxWidth = 260

	// specs is how a line begins that names a test.
	specs = `^\s*(?:(?:Describe|Context|When|It|Entry|DescribeTable|t\.Run)\b.*|func (?:Test\w*?)?)`
)

// definition is a function, a type, or a group of constants or variables.
type definition struct {
	names      []string
	head       string
	file       string
	from, to   int
	recv, text string
}

func main() {
	uses := flag.Bool("u", false, "show the lines that use it")
	list := flag.Bool("l", false, "list what is in files or packages")
	tests := flag.Bool("t", false, "find specs and tests by their text")
	flag.Parse()
	found := true
	for _, arg := range flag.Args() {
		switch {
		case *uses:
			found = showLines(regexp.MustCompile(`\b`+regexp.QuoteMeta(arg)+`\b`), false) && found
		case *tests:
			found = showLines(regexp.MustCompile(specs+`(?i:`+regexp.QuoteMeta(arg)+`)`), true) && found
		case *list:
			found = outline(arg) && found
		default:
			found = show(arg) && found
		}
	}
	if !found {
		os.Exit(1)
	}
}

func goFiles(root string) (files []string) {
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := entry.Name()
		if entry.IsDir() && path != root && (strings.HasPrefix(name, ".") || name == "bin" || name == "testdata") {
			return filepath.SkipDir
		}
		if strings.HasSuffix(path, ".go") && !strings.HasPrefix(name, "zz_generated") {
			files = append(files, path)
		}
		return nil
	})
	slices.SortStableFunc(files, func(a, b string) int { return rank(a) - rank(b) })
	return files
}

func rank(file string) int {
	if strings.HasSuffix(file, "_test.go") {
		return 1
	}
	return 0
}

func definitions(file string) (found []definition) {
	source, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, file, source, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return nil
	}
	lines := strings.Split(string(source), "\n")
	for _, decl := range parsed.Decls {
		start := decl.Pos()
		def := definition{file: file}
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			def.names = []string{decl.Name.Name}
			if decl.Recv != nil {
				def.recv = receiver(decl.Recv.List[0].Type)
			}
			if decl.Doc != nil {
				start = decl.Doc.Pos()
			}
		case *ast.GenDecl:
			if decl.Tok == token.IMPORT {
				continue
			}
			for _, spec := range decl.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					def.names = append(def.names, spec.Name.Name)
				case *ast.ValueSpec:
					for _, name := range spec.Names {
						def.names = append(def.names, name.Name)
					}
				}
			}
			if decl.Doc != nil {
				start = decl.Doc.Pos()
			}
		}
		def.head = strings.TrimSuffix(strings.TrimSpace(lines[set.Position(decl.Pos()).Line-1]), " {")
		def.from, def.to = set.Position(start).Line, set.Position(decl.End()).Line
		def.text = strings.Join(lines[def.from-1:def.to], "\n")
		found = append(found, def)
	}
	return found
}

func receiver(expr ast.Expr) string {
	switch expr := expr.(type) {
	case *ast.StarExpr:
		return receiver(expr.X)
	case *ast.IndexExpr:
		return receiver(expr.X)
	case *ast.Ident:
		return expr.Name
	}
	return ""
}

// show prints each definition of name, which may be Type.Method.
func show(name string) bool {
	recv, method, qualified := strings.Cut(name, ".")
	if !qualified {
		recv, method = "", name
	}
	n := 0
	for _, file := range goFiles(".") {
		for _, def := range definitions(file) {
			if !slices.Contains(def.names, method) || recv != "" && def.recv != recv {
				continue
			}
			n++
			fmt.Printf("== %s:%d-%d\n", def.file, def.from, def.to)
			lines := strings.Split(def.text, "\n")
			if len(lines) > maxLines {
				fmt.Println(strings.Join(lines[:maxLines], "\n"))
				fmt.Printf("… %d more lines: sed -n '%d,%dp' %s\n", len(lines)-maxLines, def.from+maxLines, def.to, def.file)
				continue
			}
			fmt.Println(def.text)
		}
	}
	if n == 0 {
		fmt.Printf("== no definition of %s at the top of a file\n", name)
	}
	return n > 0
}

func outline(path string) bool {
	files := []string{path}
	if info, err := os.Stat(path); err != nil {
		fmt.Println(err)
		return false
	} else if info.IsDir() {
		files = slices.DeleteFunc(goFiles(path), func(file string) bool {
			return strings.HasSuffix(file, "_test.go") || filepath.Dir(file) != filepath.Clean(path)
		})
	}
	for _, file := range files {
		fmt.Println("==", file)
		for _, def := range definitions(file) {
			fmt.Printf("%d-%d\t%s\n", def.from, def.to, cut(def.head, 150))
		}
	}
	return true
}

func showLines(wanted *regexp.Regexp, onlyTests bool) bool {
	n := 0
	for _, file := range goFiles(".") {
		if onlyTests && !strings.HasSuffix(file, "_test.go") {
			continue
		}
		opened, err := os.Open(file)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(opened)
		scanner.Buffer(nil, 1<<20)
		for line := 1; scanner.Scan(); line++ {
			if wanted.MatchString(scanner.Text()) {
				if n++; n <= maxUses {
					fmt.Printf("%s:%d: %s\n", file, line, cut(strings.TrimSpace(scanner.Text()), maxWidth))
				}
			}
		}
		_ = opened.Close()
	}
	if n > maxUses {
		fmt.Printf("… and %d more\n", n-maxUses)
	}
	if n == 0 {
		fmt.Println("no line")
	}
	return n > 0
}

func cut(text string, width int) string {
	if runes := []rune(text); len(runes) > width {
		return string(runes[:width]) + "…"
	}
	return text
}
