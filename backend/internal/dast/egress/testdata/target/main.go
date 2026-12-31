// A small target for the container test: https with a certificate nobody
// signed, a login, and pages that echo, redirect and never end.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"time"
)

func main() {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		log.Fatal(err)
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	sid := hex.EncodeToString(b)
	in := func(r *http.Request) bool { c, err := r.Cookie("sid"); return err == nil && c.Value == sid }
	http.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("pass") == os.Getenv("PASS") {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid})
		}
	})
	http.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		if !in(r) {
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	http.HandleFunc("GET /echo", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%v|%s|%s", in(r), r.Header.Get("Cookie"), os.Getenv("PASS"))
	})
	http.HandleFunc("GET /away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://169.254.169.254/latest/meta-data", http.StatusFound)
	})
	http.HandleFunc("GET /slow", func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		<-r.Context().Done()
		log.Printf("slow ended after %d ms", time.Since(start).Milliseconds())
	})
	s := &http.Server{Addr: ":8443", TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	log.Fatal(s.ListenAndServeTLS("", ""))
}
