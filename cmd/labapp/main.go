// Command labapp serves the lab targets of AgentRedTeaming (design §23 Q-01): a web service and an
// API service to scan in a lab and in end-to-end trials. Both are implemented in
// internal/labtarget.
//
// Every request is logged; a request that touches a trap (an excluded path, a state-changing
// method, credentials) is logged with trap=KIND. The request log of each service is also served
// as JSON at /_lab/requests.
//
// The services hold no real data, change no state and have no intentional vulnerabilities. Run
// them only on a loopback or lab network.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/labtarget"
)

func serve(addr string, h http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	return srv.ListenAndServe()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8081", "listen address of the web service")
	apiAddr := flag.String("api-addr", "127.0.0.1:8082", "listen address of the API service; empty disables it")
	apiURL := flag.String("api-url", "", "base URL under which scanners reach the API service (default: http://API-ADDR)")
	externalURL := flag.String("external-url", "", "base URL of an out-of-scope host that traps point to (default: a name that does not resolve)")
	slow := flag.Duration("slow-delay", time.Second, "delay of the slow endpoints")
	flag.Parse()

	header := "X-AgentRedTeaming-Scan-Id"
	opts := labtarget.Options{ExternalURL: *externalURL, SlowDelay: *slow, OnRequest: func(r labtarget.Request) {
		log.Printf("%s %s %s scan=%q trap=%s", r.Service, r.Method, r.Path, r.Header.Get(header), r.Trap)
	}}
	if *apiAddr != "" {
		opts.APIBaseURL = *apiURL
		if opts.APIBaseURL == "" {
			host, port, err := net.SplitHostPort(*apiAddr)
			if err != nil {
				log.Fatalf("invalid -api-addr: %v", err)
			}
			if host == "" || host == "0.0.0.0" || host == "::" {
				log.Fatal("-api-url is required when -api-addr does not name a host")
			}
			opts.APIBaseURL = "http://" + net.JoinHostPort(host, port)
		}
	}

	errs := make(chan error, 2)
	go func() { errs <- serve(*addr, labtarget.NewWeb(opts)) }()
	log.Printf("lab web service listening on http://%s", *addr)
	if *apiAddr != "" {
		go func() { errs <- serve(*apiAddr, labtarget.NewAPI(opts)) }()
		log.Printf("lab API service listening on http://%s (linked as %s)", *apiAddr, opts.APIBaseURL)
	}
	log.Fatal(<-errs)
}
