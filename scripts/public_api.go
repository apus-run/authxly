//go:build ignore

// Run from the workspace root: go run scripts/public_api.go
// Compare type information for every public package, independently of go doc
// formatting and without importing implementation packages into the snapshot.
package main

import (
	"encoding/json"
	"fmt"
	"go/importer"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
)

const root = "github.com/apus-run/authxly"

type metadata struct {
	ImportPath, Export string
	Imports            []string
	DepOnly            bool
}

func main() {
	args := []string{"list", "-deps", "-export", "-json=ImportPath,Export,Imports,DepOnly", "./...", "./storage/db/...", "./storage/rdb/...", "./contrib/authnly/...", "./contrib/authzly/...", "./contrib/oidcclient/...", "./contrib/fosite/...", "./contrib/zitadel/..."}
	cmd := exec.Command("go", args...)
	cmd.Stderr = os.Stderr
	output, err := cmd.StdoutPipe()
	must(err)
	must(cmd.Start())
	data := json.NewDecoder(output)
	files := map[string]string{}
	var public []string
	for data.More() {
		var m metadata
		must(data.Decode(&m))
		files[m.ImportPath] = m.Export
		checkImports(m)
		if m.DepOnly || strings.Contains(m.ImportPath, "/internal/") {
			continue
		}
		if m.ImportPath != root && !strings.HasPrefix(m.ImportPath, root+"/") {
			continue
		}
		public = append(public, m.ImportPath)
	}
	must(cmd.Wait())
	slices.Sort(public)
	imp := importer.ForCompiler(token.NewFileSet(), "gc", func(path string) (io.ReadCloser, error) { return os.Open(files[path]) })
	for _, path := range public {
		pkg, err := imp.Import(path)
		must(err)
		fmt.Printf("package %s\n", path)
		qualify := func(p *types.Package) string {
			if p == pkg {
				return ""
			}
			if strings.HasPrefix(p.Path(), root+"/internal/") {
				panic("public contract exposes " + p.Path())
			}
			return p.Path()
		}
		for _, name := range pkg.Scope().Names() {
			obj := pkg.Scope().Lookup(name)
			if !obj.Exported() {
				continue
			}
			switch x := obj.(type) {
			case *types.TypeName:
				printType(x, qualify)
			case *types.Const:
				fmt.Printf("%s = %s\n", types.ObjectString(x, qualify), x.Val().ExactString())
			default:
				fmt.Println(types.ObjectString(x, qualify))
			}
		}
		fmt.Println()
	}
}

func checkImports(m metadata) {
	if !strings.HasPrefix(m.ImportPath, root+"/contrib/") && !strings.HasPrefix(m.ImportPath, root+"/storage/") {
		return
	}
	for _, path := range m.Imports {
		part, ok := strings.CutPrefix(path, root+"/internal/")
		if !ok {
			continue
		}
		// Ledger supplies only a scheduling hint. Keep this bridge private to
		// the KV adapter, never individual drivers or protocol providers.
		if m.ImportPath == root+"/storage/kv" && part == "exchangegate" {
			continue
		}
		switch part {
		case "protocol", "check", "endpoints", "ssohttp", "tokenhttp":
		default:
			panic(m.ImportPath + " crosses private boundary " + path)
		}
	}
}

func printType(obj *types.TypeName, q types.Qualifier) {
	if obj.IsAlias() {
		fmt.Printf("type %s = %s\n", obj.Name(), types.TypeString(types.Unalias(obj.Type()), q))
		return
	}
	named := obj.Type().(*types.Named)
	switch t := named.Underlying().(type) {
	case *types.Struct:
		fmt.Printf("type %s struct {\n", obj.Name())
		private := false
		for i := 0; i < t.NumFields(); i++ {
			f := t.Field(i)
			if !f.Exported() {
				private = true
				continue
			}
			fmt.Print("    ")
			if !f.Embedded() {
				fmt.Print(f.Name(), " ")
			}
			fmt.Print(types.TypeString(f.Type(), q))
			if tag := t.Tag(i); tag != "" {
				fmt.Printf(" %q", tag)
			}
			fmt.Println()
		}
		if private {
			fmt.Println("    // unexported fields")
		}
		fmt.Println("}")
	default:
		fmt.Println(types.ObjectString(obj, q))
	}
	var methods []string
	for i := 0; i < named.NumMethods(); i++ {
		if m := named.Method(i); m.Exported() {
			methods = append(methods, types.ObjectString(m, q))
		}
	}
	slices.Sort(methods)
	for _, m := range methods {
		fmt.Println(m)
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
