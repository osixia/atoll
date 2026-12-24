package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const atollModule = "github.com/osixia/atoll/"

// Functions of this program that run in a task of their own, or only in the
// system VMs: the only ones that may open an IP socket.
var ipSocketTasks = map[string][]string{
	"agent/internal/vpn/office_task.go": {"join"},
	"agent/internal/vpn/server_dns.go":  {"lookupServer"},
	"agent/internal/gate/guests.go":     {"OpenGuestSockets", "answer"},
	"agent/internal/vminit/vminit.go":   {"loopbackUp"},
}

// What the agent may use of the packages of the system VMs above.
var vmPackageUses = map[string][]string{
	"agent/internal/gate":   {"Gateway", "Guest", "Private", "Tap", "ValidDomain"},
	"agent/internal/vminit": {},
}

// TestNoIPSocket keeps osixia-atoll-agent from opening an IP socket itself
// (ARCHITECTURE.md 5, « Isolement IP »), in its code and all it imports of
// ours: a connection goes through a confined task. It reads the source, not
// the libraries nor the programs run.
func TestNoIPSocket(t *testing.T) {
	top, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	seen, used := map[string]bool{}, map[string]bool{}
	var visit func(dir string)
	visit = func(dir string) {
		if seen[dir] {
			return
		}
		seen[dir] = true
		files, err := filepath.Glob(filepath.Join(top, dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no source: %v", dir, err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			source, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			path, _ := filepath.Rel(top, name)
			found, imports := ipSockets(t, path, source)
			for _, f := range found {
				if slices.Contains(ipSocketTasks[path], f.function) {
					used[path+" "+f.function] = true
					continue
				}
				t.Errorf("%s: %s in %s may open an IP socket", f.at, f.what, f.function)
			}
			for _, i := range imports {
				if d, ok := strings.CutPrefix(i, atollModule); ok {
					visit(d)
				}
			}
		}
	}
	visit("agent/cmd/osixia-atoll-agent")
	for path, functions := range ipSocketTasks {
		for _, f := range functions {
			if !used[path+" "+f] {
				t.Errorf("%s: %s opens no IP socket any more, or was renamed", path, f)
			}
		}
	}
}

// The test above sees each way to open one.
func TestNoIPSocketSees(t *testing.T) {
	for _, code := range []string{
		`net.Dial("tcp", a)`, `net.DialTimeout("udp4", a, 0)`, `(&net.Dialer{}).DialContext(ctx, "tcp4", a)`, `net.Dial(network, a)`,
		`net.Listen("tcp", a)`, `lc.ListenPacket(ctx, "udp", a)`, `net.DialTCP("tcp", nil, a)`, `net.ListenUDP("udp", a)`,
		`net.LookupHost(a)`, `r := net.Resolver{}`, `net.DefaultResolver.LookupHost(ctx, a)`,
		`http.Get(a)`, `http.DefaultClient.Do(r)`, `c := http.Client{}`, `c := http.Transport{}`, `http.ListenAndServe(a, nil)`,
		`tls.Dial("tcp", a, nil)`, `unix.Socket(unix.AF_INET, 1, 0)`, `syscall.Socket(syscall.AF_INET6, 1, 0)`, `unix.Socket(family, 1, 0)`,
		`dns.Exchange(m, a)`, `c := dns.Client{}`, `gate.OpenGuestSockets(ctx, 1)`, `f := net.Dial`,
	} {
		if found, _ := ipSockets(t, "x.go", []byte(sample(code))); len(found) == 0 {
			t.Errorf("%s goes unseen", code)
		}
	}
	for _, code := range []string{
		`net.Dial("unix", a)`, `(&net.Dialer{}).DialContext(ctx, "unix", a)`, `net.Listen("unix", a)`, `net.DialUnix("unixgram", nil, a)`,
		`unix.Socket(unix.AF_NETLINK, 1, 0)`, `c := http.Client{Transport: t}`, `c := http.Transport{DialContext: d}`, `gate.Tap(1)`,
	} {
		if found, _ := ipSockets(t, "x.go", []byte(sample(code))); len(found) != 0 {
			t.Errorf("%s: %s", code, found[0].what)
		}
	}
}

func sample(code string) string {
	return "package x\nimport \"" + atollModule + "agent/internal/gate\"\nfunc f() { " + code + " }\n"
}

type ipSocket struct{ at, what, function string }

// ipSockets finds what may open an IP socket in a file: what is not seen to
// be of another kind counts.
func ipSockets(t *testing.T, path string, source []byte) (found []ipSocket, imports []string) {
	t.Helper()
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, path, source, 0)
	if err != nil {
		t.Fatal(err)
	}
	restricted := map[string][]string{}
	for _, i := range file.Imports {
		name, _ := strconv.Unquote(i.Path.Value)
		imports = append(imports, name)
		if allowed, ok := vmPackageUses[strings.TrimPrefix(name, atollModule)]; ok {
			local := filepath.Base(name)
			if i.Name != nil {
				local = i.Name.Name
			}
			restricted[local] = allowed
		}
	}
	// The packages of the VMs are one another's.
	if _, ok := vmPackageUses[filepath.Dir(path)]; ok {
		restricted = nil
	}
	for _, d := range file.Decls {
		function := "the package"
		if f, ok := d.(*ast.FuncDecl); ok {
			function = f.Name.Name
		}
		add := func(n ast.Node, what string) {
			found = append(found, ipSocket{set.Position(n.Pos()).String(), what, function})
		}
		checked := map[ast.Node]bool{}
		ast.Inspect(d, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				s, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					break
				}
				of := identName(s.X)
				switch s.Sel.Name {
				case "Dial", "DialTimeout", "Listen", "ListenUnix", "DialUnix", "ListenUnixgram":
					if of == "net" {
						checked[s] = true
						if !literalUnix(n.Args, 0) {
							add(n, "net."+s.Sel.Name)
						}
					} else if s.Sel.Name == "Listen" && len(n.Args) == 3 && !literalUnix(n.Args, 1) {
						add(n, "Listen")
					}
				case "DialContext", "ListenPacket":
					if !literalUnix(n.Args, 0) && !literalUnix(n.Args, 1) {
						add(n, s.Sel.Name)
					}
				case "Socket":
					if of != "unix" && of != "syscall" {
						break
					}
					checked[s] = true
					family := ""
					if len(n.Args) > 0 {
						if a, ok := n.Args[0].(*ast.SelectorExpr); ok {
							family = a.Sel.Name
						}
					}
					if family != "AF_UNIX" && family != "AF_NETLINK" && family != "AF_VSOCK" {
						add(n, of+".Socket")
					}
				}
			case *ast.CompositeLit:
				s, ok := n.Type.(*ast.SelectorExpr)
				if !ok {
					break
				}
				switch identName(s.X) + "." + s.Sel.Name {
				case "http.Client":
					if !givesField(n, "Transport") {
						add(n, "http.Client without a transport")
					}
				case "http.Transport":
					if !givesField(n, "DialContext") {
						add(n, "http.Transport without a dialer")
					}
				case "net.Resolver", "dns.Client":
					add(n, identName(s.X)+"."+s.Sel.Name)
				}
			case *ast.SelectorExpr:
				of := identName(n.X)
				if allowed, ok := restricted[of]; ok && !slices.Contains(allowed, n.Sel.Name) {
					add(n, of+"."+n.Sel.Name)
				}
				if checked[n] {
					break
				}
				switch of {
				case "net":
					switch n.Sel.Name {
					case "Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "Listen", "ListenPacket", "ListenTCP", "ListenUDP", "ListenIP", "ListenMulticastUDP", "DefaultResolver":
						add(n, "net."+n.Sel.Name)
					default:
						if strings.HasPrefix(n.Sel.Name, "Lookup") || strings.HasPrefix(n.Sel.Name, "Resolve") && n.Sel.Name != "Resolver" && n.Sel.Name != "ResolveUnixAddr" {
							add(n, "net."+n.Sel.Name)
						}
					}
				case "http":
					if slices.Contains([]string{"Get", "Head", "Post", "PostForm", "DefaultClient", "DefaultTransport", "ListenAndServe", "ListenAndServeTLS"}, n.Sel.Name) {
						add(n, "http."+n.Sel.Name)
					}
				case "tls":
					if n.Sel.Name == "Dial" || n.Sel.Name == "DialWithDialer" || n.Sel.Name == "Listen" {
						add(n, "tls."+n.Sel.Name)
					}
				case "dns":
					if strings.HasPrefix(n.Sel.Name, "Exchange") || strings.HasPrefix(n.Sel.Name, "Dial") || strings.HasPrefix(n.Sel.Name, "ListenAndServe") {
						add(n, "dns."+n.Sel.Name)
					}
				case "unix", "syscall":
					if n.Sel.Name == "Socket" {
						add(n, of+".Socket")
					}
				}
			}
			return true
		})
	}
	return found, imports
}

func identName(e ast.Expr) string {
	if i, ok := e.(*ast.Ident); ok {
		return i.Name
	}
	return ""
}

// literalUnix tells whether args[i] is written as a kind of Unix socket.
func literalUnix(args []ast.Expr, i int) bool {
	if i >= len(args) {
		return false
	}
	l, ok := args[i].(*ast.BasicLit)
	return ok && (l.Value == `"unix"` || l.Value == `"unixgram"` || l.Value == `"unixpacket"`)
}

func givesField(c *ast.CompositeLit, key string) bool {
	return slices.ContainsFunc(c.Elts, func(e ast.Expr) bool {
		kv, ok := e.(*ast.KeyValueExpr)
		return ok && identName(kv.Key) == key
	})
}
