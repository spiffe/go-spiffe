// The genalias command generates the files that re-export the packages of the
// github.com/spiffe/go-spiffe/lite module at their original
// github.com/spiffe/go-spiffe/v2 import paths.
//
// For every importable package of the lite module it writes an alias.go file
// into the directory with the same relative path in the v2 module. Types,
// constants and variables are re-exported by alias or assignment. Functions
// are re-exported as real functions that forward to the lite implementation,
// so that the v2 API keeps declaring functions and callers cannot reassign
// them.
//
// The lite packages are read at the version the root go.mod requires, which is
// the version consumers of the v2 module build against, and not from the lite/
// directory. A change to the lite API therefore needs no change in the v2
// module. The re-exports change when the lite requirement is bumped to a
// release that has the new API. While the root go.mod replaces the lite module
// with the lite/ directory, that directory is what is read.
//
// A lite function whose signature names an unexported type cannot be wrapped,
// and makes the generated package fail to compile.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/format"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"log"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	liteModule = "github.com/spiffe/go-spiffe/lite"
	v2Module   = "github.com/spiffe/go-spiffe/v2"

	// liteName is the name the generated files import the lite package under.
	liteName = "lite"

	outputFile = "alias.go"

	deprecatedMarker = "Deprecated:"

	// copyNoteFormat takes liteName and the name of a variable.
	copyNoteFormat = "This variable is a copy of [%s.%s]. Assigning to one does not\n" +
		"change the other.\n"
)

func main() {
	root := flag.String("root", ".", "path to the root of the repository")
	flag.Parse()

	if err := run(*root); err != nil {
		log.Fatal(err)
	}
}

func run(root string) error {
	// The source importer resolves the imports of the lite packages through
	// the go command. Outside the workspace it resolves them the way the root
	// go.mod does, consistently with requiredLiteDir.
	if err := os.Setenv("GOWORK", "off"); err != nil {
		return err
	}
	liteRoot, err := requiredLiteDir(root)
	if err != nil {
		return err
	}
	dirs, err := packageDirs(liteRoot)
	if err != nil {
		return err
	}

	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "source", nil)
	for _, rel := range dirs {
		litePath := path.Join(liteModule, filepath.ToSlash(rel))
		src, err := generateDir(fset, imp, filepath.Join(liteRoot, rel), litePath)
		if err != nil {
			return err
		}
		if src == nil {
			continue
		}

		out := filepath.Join(root, rel, outputFile)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		//nolint:gosec // generated source is not sensitive
		if err := os.WriteFile(out, src, 0o644); err != nil {
			return err
		}
		fmt.Printf("generated %s from %s\n", path.Join(filepath.ToSlash(rel), outputFile), litePath)
	}
	return nil
}

// requiredLiteDir returns the directory holding the source of the lite module
// at the version required by the go.mod in root, downloading it if needed. A
// replace directive in that go.mod is honored.
func requiredLiteDir(root string) (string, error) {
	dir, err := goOutput(root, "list", "-m", "-f", "{{.Dir}}", liteModule)
	if err != nil {
		return "", err
	}
	if dir != "" {
		return dir, nil
	}

	// The go command reports no directory for a module that is not in the
	// module cache yet.
	if _, err := goOutput(root, "mod", "download", liteModule); err != nil {
		return "", err
	}
	dir, err = goOutput(root, "list", "-m", "-f", "{{.Dir}}", liteModule)
	if err != nil {
		return "", err
	}
	if dir == "" {
		return "", fmt.Errorf("the go command reports no directory for %s", liteModule)
	}
	return dir, nil
}

// goOutput runs the go command in dir, outside any workspace, and returns its
// trimmed standard output.
func goOutput(dir string, args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// packageDirs returns the directories under liteRoot that can hold an
// importable package, relative to liteRoot.
func packageDirs(liteRoot string) ([]string, error) {
	var dirs []string
	err := filepath.WalkDir(liteRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		if name := d.Name(); name == "internal" || name == "testdata" || strings.HasPrefix(name, ".") {
			return filepath.SkipDir
		}
		rel, err := filepath.Rel(liteRoot, p)
		if err != nil {
			return err
		}
		dirs = append(dirs, rel)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list lite packages: %w", err)
	}
	return dirs, nil
}

// generateDir returns the source of the file re-exporting the lite package in
// dir. It returns nil if dir holds no Go package or the package exports
// nothing.
func generateDir(fset *token.FileSet, imp types.Importer, dir, litePath string) ([]byte, error) {
	pkg, err := build.ImportDir(dir, 0)
	if err != nil {
		var noGoErr *build.NoGoError
		if errors.As(err, &noGoErr) {
			return nil, nil
		}
		return nil, fmt.Errorf("load %s: %w", dir, err)
	}

	files, err := parseFiles(fset, dir, pkg.GoFiles)
	if err != nil {
		return nil, err
	}
	excluded, err := parseFiles(fset, dir, slices.DeleteFunc(pkg.IgnoredGoFiles, isTestFile))
	if err != nil {
		return nil, err
	}
	return generate(fset, imp, litePath, files, excluded)
}

func isTestFile(name string) bool {
	return strings.HasSuffix(name, "_test.go")
}

func parseFiles(fset *token.FileSet, dir string, names []string) ([]*ast.File, error) {
	files := make([]*ast.File, 0, len(names))
	for _, name := range names {
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ParseComments)
		if err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	return files, nil
}

// generate returns the source of the file re-exporting the package made of
// files, whose import path is litePath. The excluded files belong to the same
// package but are left out of the build by a build constraint. It returns nil
// if the package exports nothing.
func generate(
	fset *token.FileSet, imp types.Importer, litePath string, files, excluded []*ast.File,
) ([]byte, error) {
	conf := types.Config{Importer: imp}
	pkg, err := conf.Check(litePath, fset, files, nil)
	if err != nil {
		return nil, fmt.Errorf("type-check %s: %w", litePath, err)
	}
	if err := checkExcluded(fset, pkg, excluded); err != nil {
		return nil, err
	}

	g := &generator{
		pkg:     pkg,
		imports: map[string]string{liteName: litePath},
	}
	var packageDoc string
	docs := make(map[string]string)
	for _, file := range files {
		if doc := file.Doc.Text(); doc != "" {
			packageDoc = doc
		}
		collectDocs(file, docs)
	}

	var typeNames, constNames, varNames []string
	var funcs bytes.Buffer
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		if !ast.IsExported(name) {
			continue
		}
		switch obj := scope.Lookup(name).(type) {
		case *types.TypeName:
			if isGeneric(obj.Type()) {
				return nil, fmt.Errorf("%s.%s: generic types are not supported", litePath, name)
			}
			typeNames = append(typeNames, name)
		case *types.Const:
			constNames = append(constNames, name)
		case *types.Var:
			varNames = append(varNames, name)
		case *types.Func:
			decl, err := g.funcDecl(obj)
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", litePath, name, err)
			}
			funcs.WriteString("\n")
			writeDoc(&funcs, docs[name])
			funcs.WriteString(decl)
		default:
			return nil, fmt.Errorf("%s.%s: unsupported declaration %T", litePath, name, obj)
		}
	}
	if len(typeNames)+len(constNames)+len(varNames)+funcs.Len() == 0 {
		return nil, nil
	}

	var out bytes.Buffer
	fmt.Fprintf(&out, "// Code generated by genalias from %s; DO NOT EDIT.\n\n", litePath)
	writePackageDoc(&out, pkg.Name(), litePath, packageDoc)
	fmt.Fprintf(&out, "package %s\n\n", pkg.Name())
	g.writeImports(&out)
	writeGroup(&out, "type", typeNames, docs)
	writeGroup(&out, "const", constNames, docs)
	writeGroup(&out, "var", varNames, withCopyNotes(docs, varNames))
	out.Write(funcs.Bytes())

	src, err := format.Source(out.Bytes())
	if err != nil {
		return nil, fmt.Errorf("format the file generated for %s: %w", litePath, err)
	}
	return src, nil
}

// checkExcluded fails if a file excluded by a build constraint declares an
// exported identifier that the files in the build do not. Re-exporting it
// would need a generated file under the same constraint.
func checkExcluded(fset *token.FileSet, pkg *types.Package, excluded []*ast.File) error {
	for _, file := range excluded {
		docs := make(map[string]string)
		collectDocs(file, docs)
		for name := range docs {
			if ast.IsExported(name) && pkg.Scope().Lookup(name) == nil {
				return fmt.Errorf("%s: %s is only declared under a build constraint, which is not supported",
					fset.Position(file.Package).Filename, name)
			}
		}
	}
	return nil
}

// collectDocs records the doc comment of every package-level declaration in
// file, keyed by the declared name. Declarations without a doc comment are
// recorded with an empty one.
func collectDocs(file *ast.File, docs map[string]string) {
	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			if decl.Recv == nil {
				docs[decl.Name.Name] = decl.Doc.Text()
			}
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					docs[spec.Name.Name] = specDoc(decl, spec.Doc)
				case *ast.ValueSpec:
					for _, name := range spec.Names {
						docs[name.Name] = specDoc(decl, spec.Doc)
					}
				}
			}
		}
	}
}

// specDoc returns the doc comment of a spec in decl. A spec without a comment
// of its own takes the one on the declaration, which is where a declaration
// with a single spec usually carries it. A deprecation notice on a group
// covers every spec in it, so a spec with its own comment still gets it.
func specDoc(decl *ast.GenDecl, doc *ast.CommentGroup) string {
	if doc == nil {
		return decl.Doc.Text()
	}
	text := doc.Text()
	notice := deprecationNotice(decl.Doc.Text())
	if notice == "" || deprecationNotice(text) != "" {
		return text
	}
	return text + "\n" + notice
}

// deprecationNotice returns the paragraph of doc that starts with the marker
// of a deprecated declaration, or an empty string if there is none.
func deprecationNotice(doc string) string {
	for paragraph := range strings.SplitSeq(doc, "\n\n") {
		if strings.HasPrefix(paragraph, deprecatedMarker) {
			return strings.TrimRight(paragraph, "\n") + "\n"
		}
	}
	return ""
}

// withCopyNotes returns docs with a note added to the comment of each of the
// given variables. Go cannot alias a variable, so the generated one is a copy
// and assigning to it does not reach the code in the lite module.
func withCopyNotes(docs map[string]string, varNames []string) map[string]string {
	noted := maps.Clone(docs)
	for _, name := range varNames {
		note := fmt.Sprintf(copyNoteFormat, liteName, name)
		if doc := noted[name]; doc != "" {
			note = doc + "\n" + note
		}
		noted[name] = note
	}
	return noted
}

func isGeneric(typ types.Type) bool {
	switch typ := typ.(type) {
	case *types.Named:
		return typ.TypeParams().Len() > 0
	case *types.Alias:
		return typ.TypeParams().Len() > 0
	default:
		return false
	}
}

type generator struct {
	pkg *types.Package

	// imports maps the name of each package the generated file imports to its
	// import path.
	imports map[string]string

	// err is the first error found while qualifying a type, which cannot
	// report it itself.
	err error
}

// funcDecl returns the declaration of a function that forwards to fn.
func (g *generator) funcDecl(fn *types.Func) (string, error) {
	sig := fn.Signature()
	if sig.TypeParams().Len() > 0 {
		return "", errors.New("generic functions are not supported")
	}

	params := make([]string, 0, sig.Params().Len())
	args := make([]string, 0, sig.Params().Len())
	for i := range sig.Params().Len() {
		param := sig.Params().At(i)
		name := param.Name()
		if name == "" || name == "_" {
			name = fmt.Sprintf("arg%d", i)
		}
		if name == liteName {
			return "", fmt.Errorf("parameter %q shadows the import of the lite package", name)
		}

		typ := g.typeString(param.Type())
		arg := name
		if sig.Variadic() && i == sig.Params().Len()-1 {
			slice, ok := param.Type().(*types.Slice)
			if !ok {
				return "", fmt.Errorf("variadic parameter %q has type %s, which is not a slice",
					name, param.Type())
			}
			typ = "..." + g.typeString(slice.Elem())
			arg += "..."
		}
		params = append(params, name+" "+typ)
		args = append(args, arg)
	}

	call := fmt.Sprintf("%s.%s(%s)", liteName, fn.Name(), strings.Join(args, ", "))
	if sig.Results().Len() > 0 {
		call = "return " + call
	}
	results := g.resultString(sig.Results())
	decl := fmt.Sprintf("func %s(%s) %s {\n%s\n}\n", fn.Name(), strings.Join(params, ", "), results, call)
	return decl, g.err
}

func (g *generator) resultString(results *types.Tuple) string {
	switch {
	case results.Len() == 0:
		return ""
	case results.Len() == 1 && results.At(0).Name() == "":
		return g.typeString(results.At(0).Type())
	default:
		return g.typeString(results)
	}
}

func (g *generator) typeString(typ types.Type) string {
	return types.TypeString(typ, g.qualify)
}

// qualify returns the name that refers to pkg in the generated file, and
// records the import it needs. Other lite packages are referred to by their v2
// import path, which keeps the v2 API documented in terms of v2 types.
func (g *generator) qualify(pkg *types.Package) string {
	if pkg == g.pkg {
		return ""
	}

	importPath := pkg.Path()
	if rest, ok := strings.CutPrefix(importPath, liteModule+"/"); ok {
		importPath = v2Module + "/" + rest
	}
	name := pkg.Name()
	if imported, ok := g.imports[name]; ok && imported != importPath {
		g.err = errors.Join(g.err,
			fmt.Errorf("packages %s and %s are both named %s", imported, importPath, name))
	}
	g.imports[name] = importPath
	return name
}

func (g *generator) writeImports(out *bytes.Buffer) {
	var std, other []string
	for name, importPath := range g.imports {
		spec := fmt.Sprintf("%q", importPath)
		if name != path.Base(importPath) {
			spec = name + " " + spec
		}
		if first, _, _ := strings.Cut(importPath, "/"); strings.Contains(first, ".") {
			other = append(other, spec)
		} else {
			std = append(std, spec)
		}
	}
	// format.Source sorts the specs within each group.
	out.WriteString("import (\n")
	out.WriteString(strings.Join(std, "\n"))
	out.WriteString("\n\n")
	out.WriteString(strings.Join(other, "\n"))
	out.WriteString("\n)\n")
}

func writePackageDoc(out *bytes.Buffer, name, litePath, doc string) {
	if doc == "" {
		fmt.Fprintf(out, "// Package %s re-exports\n// [%s]\n", name, litePath)
		out.WriteString("// so that existing importers of " + v2Module + "\n")
		out.WriteString("// continue to work unchanged.\n")
		return
	}
	writeDoc(out, doc)
	fmt.Fprintf(out, "//\n// The implementation lives in\n// [%s].\n", litePath)
	out.WriteString("// This package re-exports it so that existing importers of\n")
	out.WriteString("// " + v2Module + " continue to work unchanged.\n")
}

// writeGroup writes a declaration group of the given kind that re-exports
// names from the lite package.
func writeGroup(out *bytes.Buffer, kind string, names []string, docs map[string]string) {
	if len(names) == 0 {
		return
	}
	fmt.Fprintf(out, "\n%s (\n", kind)
	for i, name := range names {
		if i > 0 {
			out.WriteString("\n")
		}
		writeDoc(out, docs[name])
		fmt.Fprintf(out, "%s = %s.%s\n", name, liteName, name)
	}
	out.WriteString(")\n")
}

// writeDoc writes doc, the text of a doc comment, as a comment.
func writeDoc(out *bytes.Buffer, doc string) {
	if doc == "" {
		return
	}
	for line := range strings.SplitSeq(strings.TrimRight(doc, "\n"), "\n") {
		out.WriteString(strings.TrimRight("// "+line, " "))
		out.WriteString("\n")
	}
}
