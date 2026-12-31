package authxly_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/importer"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/model"
	port "github.com/apus-run/authxly/store"
)

const rootModule = "github.com/apus-run/authxly"

// Test both directions: consumers and third-party implementations must still compile.
type registryContract interface {
	Client(context.Context, ax.ClientID) (ax.Client, error)
	VerifySecret(context.Context, ax.ClientID, string) error
}

func TestClientDirectoryContract(t *testing.T) {
	var _ registryContract = ledger.Ledger{}
	var _ registryContract = (*ax.StaticClients)(nil)
	var _ ax.ClientRegistry = registryContract(nil)
}

type readerContract interface {
	port.QueueReader
	Grant(context.Context, ax.GrantID) (ax.Grant, error)
	GrantByFamily(context.Context, ax.FamilyID) (ax.Grant, error)
	Token(context.Context, model.Digest) (model.Token, error)
	Interaction(context.Context, ax.InteractionID) (model.Interaction, error)
	Grants(context.Context, ax.GrantQuery) (ax.GrantPage, error)
	State() port.StateReader
}
type txContract interface {
	port.QueueTx
	readerContract
	CreateGrant(context.Context, ax.Grant) error
	ActivateGrant(context.Context, model.Activation) error
	RevokeGrant(context.Context, model.GrantRevocation) error
	CreateToken(context.Context, model.Token) error
	ConsumeToken(context.Context, model.Digest, time.Time) error
	RevokeToken(context.Context, model.Digest, time.Time) error
	PutInteraction(context.Context, model.Interaction) error
	DeleteInteraction(context.Context, ax.InteractionID) error
	AppendEvent(context.Context, ax.Event) error
	StateTx() port.StateTx
}
type storeContract interface {
	DeleteExpired(context.Context, time.Time, int) (int, error)
	View(context.Context, func(ax.Reader) error) error
	Update(context.Context, func(ax.Tx) error) error
}

func TestStoreContracts(t *testing.T) {
	for _, pair := range [][2]reflect.Type{
		{reflect.TypeFor[ax.Reader](), reflect.TypeFor[readerContract]()},
		{reflect.TypeFor[ax.Store](), reflect.TypeFor[storeContract]()},
		{reflect.TypeFor[ax.Tx](), reflect.TypeFor[txContract]()},
	} {
		got, want := pair[0], pair[1]
		if got.Kind() != reflect.Interface || !got.Implements(want) || !want.Implements(got) {
			t.Errorf("%v: method set differs from %v", got, want)
		}
	}
}

func goListExport(t *testing.T, args ...string) []struct{ ImportPath, Export string } {
	t.Helper()
	out, err := exec.Command("go", append([]string{"list", "-json=ImportPath,Export"}, args...)...).Output()
	if err != nil {
		t.Fatal(err)
	}
	var pkgs []struct{ ImportPath, Export string }
	for dec := json.NewDecoder(bytes.NewReader(out)); dec.More(); {
		var p struct{ ImportPath, Export string }
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}

func collectForeignTypes(t types.Type, seen map[types.Type]bool, found map[string]bool) {
	if seen[t] {
		return
	}
	seen[t] = true
	switch v := t.(type) {
	case *types.Named:
		pkg := v.Obj().Pkg()
		if pkg == nil {
			return
		}
		if first, _, _ := strings.Cut(pkg.Path(), "/"); strings.Contains(first, ".") {
			if pkg.Path() != rootModule && !strings.HasPrefix(pkg.Path(), rootModule+"/") {
				found[pkg.Path()+"."+v.Obj().Name()] = true
				return
			}
		} else {
			return // Go standard library
		}
		for i := 0; i < v.NumMethods(); i++ {
			m := v.Method(i)
			if m.Exported() {
				collectForeignTypes(m.Type(), seen, found)
			}
		}
		collectForeignTypes(v.Underlying(), seen, found)
	case *types.Pointer:
		collectForeignTypes(v.Elem(), seen, found)
	case *types.Slice:
		collectForeignTypes(v.Elem(), seen, found)
	case *types.Array:
		collectForeignTypes(v.Elem(), seen, found)
	case *types.Map:
		collectForeignTypes(v.Key(), seen, found)
		collectForeignTypes(v.Elem(), seen, found)
	case *types.Signature:
		collectForeignTypes(v.Params(), seen, found)
		collectForeignTypes(v.Results(), seen, found)
	case *types.Tuple:
		for i := 0; i < v.Len(); i++ {
			collectForeignTypes(v.At(i).Type(), seen, found)
		}
	case *types.Struct:
		for i := 0; i < v.NumFields(); i++ {
			f := v.Field(i)
			if f.Exported() || f.Embedded() {
				collectForeignTypes(f.Type(), seen, found)
			}
		}
	case *types.Interface:
		for i := 0; i < v.NumMethods(); i++ {
			collectForeignTypes(v.Method(i).Type(), seen, found)
		}
		for i := 0; i < v.NumEmbeddeds(); i++ {
			collectForeignTypes(v.EmbeddedType(i), seen, found)
		}
	}
}

// TestPublicAPIHasNoThirdPartyTypes guards the root module boundary so no
// third-party named type can leak into exported declarations.
func TestPublicAPIHasNoThirdPartyTypes(t *testing.T) {
	targets := []string{rootModule, rootModule + "/resource", rootModule + "/providertest", rootModule + "/storage/memory", rootModule + "/storetest"}
	exports := map[string]string{}
	for _, p := range goListExport(t, append([]string{"-export", "-deps"}, targets...)...) {
		exports[p.ImportPath] = p.Export
	}
	imp := importer.ForCompiler(token.NewFileSet(), "gc", func(path string) (io.ReadCloser, error) {
		return os.Open(exports[path])
	})
	for _, pkgPath := range targets {
		pkg, err := imp.Import(pkgPath)
		if err != nil {
			t.Fatal(pkgPath, err)
		}
		found := map[string]bool{}
		seen := map[types.Type]bool{}
		for _, name := range pkg.Scope().Names() {
			if obj := pkg.Scope().Lookup(name); obj.Exported() {
				collectForeignTypes(obj.Type(), seen, found)
			}
		}
		for typ := range found {
			t.Errorf("%s exposes third-party type %s", pkg.Path(), typ)
		}
	}
}

// TestCoreDependencies enforces zero third-party transitive dependencies in the root module.
func TestCoreDependencies(t *testing.T) {
	for _, target := range []string{rootModule, rootModule + "/resource", rootModule + "/providertest", rootModule + "/storage/memory", rootModule + "/storetest"} {
		for _, p := range goListExport(t, "-deps", target) {
			if first, _, _ := strings.Cut(p.ImportPath, "/"); strings.Contains(first, ".") &&
				p.ImportPath != rootModule && !strings.HasPrefix(p.ImportPath, rootModule+"/") {
				t.Errorf("%s unexpectedly depends on third-party package %s", target, p.ImportPath)
			}
		}
	}
}

func TestAllOfPolicy(t *testing.T) {
	access := ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"openid", "read"}}
	allow := ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil })
	deny := ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return false, nil })
	boom := errors.New("policy backend down")
	fail := ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return false, boom })

	if err := ax.Check(t.Context(), ax.AllOf(), access); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("empty AllOf = %v, want ErrDenied", err)
	}
	if err := ax.Check(t.Context(), ax.AllOf(allow, nil), access); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("AllOf with nil = %v, want ErrDenied", err)
	}
	if err := ax.Check(t.Context(), ax.AllOf(allow, allow), access); err != nil {
		t.Fatalf("AllOf(allow, allow) = %v, want nil", err)
	}
	if err := ax.Check(t.Context(), ax.AllOf(allow, deny), access); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("AllOf(allow, deny) = %v, want ErrDenied", err)
	}
	if err := ax.Check(t.Context(), ax.AllOf(allow, fail), access); !errors.Is(err, boom) {
		t.Fatalf("AllOf(allow, fail) = %v, want boom", err)
	}
}

func TestNotifyGrantIssuedRecoversPanic(t *testing.T) {
	called := false
	deps := protocol.Host{
		Browser: protocol.Browser{
			GrantIssued: func(_ context.Context, _ ax.GrantID, _ ax.Access) {
				called = true
				panic("observer exploded")
			},
		},
	}
	deps.NotifyGrantIssued(t.Context(), "grant-1", ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"openid"}})
	if !called {
		t.Fatal("GrantIssued was not invoked")
	}
}
