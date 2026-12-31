package ipc

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// wireCodeSources are the packages whose error codes reach the wire: the broker,
// which decides them, and this package, which adds its own and carries the
// broker's.
var wireCodeSources = []string{".", "../../pkg/auth"}

// passThroughErrorCodes are the non-literal expressions allowed in an error-code
// position. Each carries a code that was a literal somewhere this test already
// reads: a broker reply relayed by the IPC layer, a refusal decided earlier and
// recorded, or sendErrorResponse's own parameter. Anything else in that position
// fails the test, because a code built at run time is one nothing here can check.
var passThroughErrorCodes = map[string]bool{
	"authResponse.ErrorCode":    true,
	"admission.errorCode":       true,
	"session.outcome.errorCode": true,
	"errorCode":                 true,
}

// TestEveryErrorCodeOnTheWireIsRegistered is #306's check, after oauth2-pam's own
// for #149. Every error code the broker, the IPC server or the PAM module puts
// on the wire or acts on has to be one protocol version 1 registers, or one of
// this broker's dialect codes. A code that drifts in without being registered
// upstream is caught here and not by a second implementation that doesn't
// understand it.
//
// It reads the source rather than exercising each path, so a code on a path no
// test reaches is checked too. Audit events are skipped: their codes are the
// operator's, finer-grained on purpose, and never sent to a client.
func TestEveryErrorCodeOnTheWireIsRegistered(t *testing.T) {
	codes := map[string][]string{} // code -> where it was found

	for _, dir := range wireCodeSources {
		for code, where := range wireCodesInPackage(t, dir) {
			codes[code] = append(codes[code], where...)
		}
	}
	for code, where := range codesTheModuleActsOn(t, "../../cmd/pam-module/cgo_bridge_linux.c") {
		codes[code] = append(codes[code], where...)
	}

	// The scan has to have found the codes it is obviously meant to find, or a
	// change to how replies are built could leave it checking nothing.
	for _, must := range []string{"RATE_LIMITED", "SESSION_EXPIRED", "POLICY_DENIED", "PEER_REFUSED", "NO_PROVIDER", "MAPPING_REFUSED"} {
		if _, ok := codes[must]; !ok {
			t.Errorf("the scan did not find %s, which the broker certainly sends; it is not reading what it should", must)
		}
	}

	var unregistered []string
	for code := range codes {
		if !registeredErrorCodes[code] && !dialectErrorCodes[code] {
			unregistered = append(unregistered, code)
		}
	}
	sort.Strings(unregistered)
	for _, code := range unregistered {
		t.Errorf("%s reaches the wire but protocol version 1 does not register it; register it upstream "+
			"(oauth2-pam docs/wire-protocol.md) or use the registered code. Found at: %s",
			code, strings.Join(codes[code], ", "))
	}

	for code := range dialectErrorCodes {
		if registeredErrorCodes[code] {
			t.Errorf("%s is listed as both registered and dialect", code)
		}
	}
}

// wireCodesInPackage returns the error codes the non-test Go files in dir can put
// in a reply, with where each was found.
func wireCodesInPackage(t *testing.T, dir string) map[string][]string {
	t.Helper()

	fset := token.NewFileSet()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatalf("listing %s: %v", dir, err)
	}

	codes := map[string][]string{}
	record := func(lit ast.Expr, context string) {
		where := fset.Position(lit.Pos()).String()
		basic, ok := lit.(*ast.BasicLit)
		if !ok || basic.Kind != token.STRING {
			if expr := exprString(lit); !passThroughErrorCodes[expr] {
				t.Errorf("%s: %s takes %s, which is not a literal this test can check", where, context, expr)
			}
			return
		}
		code, err := strconv.Unquote(basic.Value)
		if err != nil {
			t.Fatalf("%s: unquoting %s: %v", where, basic.Value, err)
		}
		if code != "" {
			codes[code] = append(codes[code], where)
		}
	}

	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parsing %s: %v", path, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CompositeLit:
				typeName := exprString(n.Type)
				if strings.HasSuffix(typeName, "AuditEvent") {
					return false // the operator's codes, not the wire's
				}
				if typeName == "sessionOutcome" && len(n.Elts) > 0 {
					if _, keyed := n.Elts[0].(*ast.KeyValueExpr); !keyed {
						record(n.Elts[0], "a sessionOutcome")
					}
				}
				for _, elt := range n.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if key, ok := kv.Key.(*ast.Ident); ok && (key.Name == "ErrorCode" || key.Name == "errorCode") {
						record(kv.Value, typeName+"."+key.Name)
					}
				}
			case *ast.CallExpr:
				if name := exprString(n.Fun); strings.HasSuffix(name, "sendErrorResponse") && len(n.Args) >= 2 {
					record(n.Args[1], "sendErrorResponse")
				}
			case *ast.FuncDecl:
				// clientErrorMessage's cases are the codes it has a message for, and a
				// message for a code nobody may send is a code drifting back in.
				if n.Name.Name == "clientErrorMessage" {
					ast.Inspect(n.Body, func(m ast.Node) bool {
						if clause, ok := m.(*ast.CaseClause); ok {
							for _, value := range clause.List {
								record(value, "a clientErrorMessage case")
							}
						}
						return true
					})
					return false
				}
			}
			return true
		})
	}
	return codes
}

// codesTheModuleActsOn returns the error codes the PAM module compares a reply
// against, with where each was found. A module that branches on a code the
// protocol doesn't have is waiting for a reply that never comes.
func codesTheModuleActsOn(t *testing.T, path string) map[string][]string {
	t.Helper()

	data, err := os.ReadFile(path) // #nosec G304 -- a fixed path in this repository
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	compare := regexp.MustCompile(`strcmp\(\s*\w+\s*,\s*"([A-Z][A-Z_]+)"\s*\)`)
	codes := map[string][]string{}
	for i, line := range strings.Split(string(data), "\n") {
		for _, m := range compare.FindAllStringSubmatch(line, -1) {
			codes[m[1]] = append(codes[m[1]], path+":"+strconv.Itoa(i+1))
		}
	}
	return codes
}

// exprString renders the identifiers and selectors that name a type, a function
// or a value; anything more complex is shown as its node type.
func exprString(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return exprString(e.X) + "." + e.Sel.Name
	case *ast.StarExpr:
		return exprString(e.X)
	case *ast.CallExpr:
		return exprString(e.Fun) + "(...)"
	case nil:
		return ""
	default:
		return fmt.Sprintf("%T", e)
	}
}
