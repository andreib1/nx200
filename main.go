// Command nx200 exercises the encrypted TP-Link Archer NX200 router API.
//
// Usage:
//
//	nx200 <operation> [args...]
//
// Operations:
//
//	login                        just log in and report session state
//	getlist <oid>                gl  — fetch a table (e.g. DEV2_IP_INTF)
//	getobj  <oid> [stack]        go  — fetch an object
//	search  <oid> [key=value...] so  — paginated search
//
// Environment variables:
//
//	NX200_ADDR   router base URL (default https://192.168.1.1)
//	NX200_USER   admin username (default admin)
//	NX200_PASS   admin password (required)
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"nx200/internal/nx200"
)

func main() {
	addr := envOr("NX200_ADDR", "https://192.168.1.1")
	user := envOr("NX200_USER", "user")
	pass := os.Getenv("NX200_PASS")
	if pass == "" {
		fmt.Fprintln(os.Stderr, "NX200_PASS not set")
		os.Exit(2)
	}
	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}

	client, err := nx200.NewClient(addr, user, pass)
	if err != nil {
		die(err)
	}
	if err := client.Login(); err != nil {
		die(fmt.Errorf("login: %w", err))
	}
	if os.Getenv("NX200_ALLOW_WRITES") == "1" {
		client.EnableWrites(true)
	}
	fmt.Println("login: ok")

	switch args[0] {
	case "login":
		// nothing more to do
	case "getlist":
		need(args, 2)
		printEnv(client.GetList(args[1]))
	case "getobj":
		need(args, 2)
		stack := ""
		if len(args) > 2 {
			stack = args[2]
		}
		printEnv(client.GetObject(args[1], stack))
	case "search":
		need(args, 2)
		extra := map[string]interface{}{}
		for _, kv := range args[2:] {
			parts := strings.SplitN(kv, "=", 2)
			if len(parts) == 2 {
				extra[parts[0]] = parts[1]
			}
		}
		printEnv(client.Search(args[1], extra))
	case "set", "add", "del":
		need(args, 2)
		fields := map[string]interface{}{}
		for _, kv := range args[2:] {
			parts := strings.SplitN(kv, "=", 2)
			if len(parts) == 2 {
				fields[parts[0]] = parts[1]
			}
		}
		var res *nx200.MutationResult
		switch args[0] {
		case "set":
			res, err = client.Set(args[1], fields)
		case "add":
			res, err = client.Add(args[1], fields)
		case "del":
			res, err = client.Del(args[1], fields)
		}
		printMutation(res, err)
	case "op":
		need(args, 2)
		fields := map[string]interface{}{}
		for _, kv := range args[2:] {
			parts := strings.SplitN(kv, "=", 2)
			if len(parts) == 2 {
				fields[parts[0]] = parts[1]
			}
		}
		res, err := client.Operate(args[1], fields)
		printMutation(res, err)
	default:
		usage()
		os.Exit(2)
	}
}

func printMutation(res *nx200.MutationResult, err error) {
	if err != nil {
		die(err)
	}
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
}

func printEnv(env *nx200.ResponseEnvelope, err error) {
	if err != nil {
		die(err)
	}
	out, _ := json.MarshalIndent(env, "", "  ")
	fmt.Println(string(out))
}

func need(args []string, n int) {
	if len(args) < n {
		usage()
		os.Exit(2)
	}
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: nx200 <operation> [args...]
  login
  getlist <oid>
  getobj  <oid> [stack]
  search  <oid> [key=value...]
  set     <oid> k=v [k=v...]   (needs NX200_ALLOW_WRITES=1)
  add     <oid> k=v [k=v...]   (needs NX200_ALLOW_WRITES=1)
  del     <oid> k=v [k=v...]   (needs NX200_ALLOW_WRITES=1)
  op      <act-oid> [k=v...]   (needs NX200_ALLOW_WRITES=1)

environment: NX200_ADDR, NX200_USER, NX200_PASS, NX200_ALLOW_WRITES`)
}
