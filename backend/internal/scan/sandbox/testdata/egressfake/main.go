// egressfake stands in for warden-egress and for a DAST scanner in the
// integration tests of the sandbox's networks (docker and kubernetes).
//
//	egressfake                     prints "ready", listens on :3128 and reads commands
//	                               from stdin until it closes: "dial HOST:PORT" answers
//	                               "ok" or "fail", "bytes N" writes a line of N bytes,
//	                               "exit N" exits
//	egressfake probe FILE ADDR…    writes which addresses connect, as JSON
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

func reaches(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func main() {
	if len(os.Args) > 3 && os.Args[1] == "probe" {
		out := map[string]bool{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, a := range os.Args[3:] {
			wg.Go(func() {
				ok := reaches(a)
				mu.Lock()
				defer mu.Unlock()
				out[a] = ok
			})
		}
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := net.DefaultResolver.LookupHost(ctx, "example.com")
			mu.Lock()
			defer mu.Unlock()
			out["dns"] = err == nil
		})
		wg.Wait()
		b, _ := json.Marshal(out)
		if err := os.WriteFile(os.Args[2], b, 0o644); err != nil {
			panic(err)
		}
		return
	}
	l, err := net.Listen("tcp", ":3128")
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	fmt.Println("ready")
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		cmd, arg, _ := strings.Cut(in.Text(), " ")
		n, _ := strconv.Atoi(arg)
		switch cmd {
		case "dial":
			if reaches(arg) {
				fmt.Println("ok")
			} else {
				fmt.Println("fail")
			}
		case "bytes":
			fmt.Println(strings.Repeat("x", n))
		case "exit":
			fmt.Fprintln(os.Stderr, "a password in a crash dump")
			fmt.Fprintln(os.Stderr, "warden-egress: gave up")
			os.Exit(n)
		}
	}
}
