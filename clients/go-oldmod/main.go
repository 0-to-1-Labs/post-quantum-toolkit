// One HTTPS request with Go net/http. Exit 0 only when the server gave an HTTP answer.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"time"
)

func main() {
	fmt.Printf("client: Go net/http %s, go.mod says go 1.22; tls: crypto/tls %s\n", runtime.Version(), runtime.Version())
	pem, err := os.ReadFile(os.Getenv("PQTK_CA_FILE"))
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(2)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		// A certificate that this Go version cannot parse is not a trust root.
		fmt.Println("error: no certificate of the CA file is usable as a trust root")
		os.Exit(1)
	}
	// Default settings, except the trust roots. PQTK_MIN_TLS13=1 sets a minimum of
	// TLS 1.3: a test uses it to show a difference in what Go then sends.
	config := &tls.Config{RootCAs: roots}
	if os.Getenv("PQTK_PQ") == "on" {
		// The PQ setting: an explicit group list. It needs Go 1.24 or later.
		config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	}
	if os.Getenv("PQTK_MIN_TLS13") == "1" {
		config.MinVersion = tls.VersionTLS13
	}
	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: config},
	}
	response, err := client.Get(os.Getenv("PQTK_URL") + "/" + os.Getenv("PQTK_REQUEST_ID"))
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	defer response.Body.Close()
	fmt.Println("http status:", response.StatusCode)
}
