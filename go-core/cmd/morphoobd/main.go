package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/zhang-sudo404/MorphOOB/go-core/internal/oob"
)

func main() {
	httpListen := flag.String("http-listen", "127.0.0.1:9091", "OOB HTTP listener address")
	dnsListen := flag.String("dns-listen", "127.0.0.1:15353", "OOB UDP DNS listener address (empty to disable)")
	controlListen := flag.String("control-listen", "127.0.0.1:9092", "control API address (keep loopback)")
	advertise := flag.String("advertise", "", "base URL advertised to targets, e.g. http://host.docker.internal:9091 (defaults to the bound HTTP address)")
	dnsAnswer := flag.String("dns-answer", "127.0.0.1", "IPv4 address returned for DNS A queries")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("morphoobd %s\n", oob.Version)
		return
	}

	srv := oob.NewServer("")
	if err := srv.SetDNSAnswerIP(*dnsAnswer); err != nil {
		log.Fatalf("dns-answer: %v", err)
	}

	httpAddr, err := srv.StartHTTP(*httpListen)
	if err != nil {
		log.Fatalf("start OOB HTTP listener: %v", err)
	}
	if *advertise != "" {
		srv.SetBaseURL(*advertise)
	}

	dnsAddr := ""
	if *dnsListen != "" {
		dnsAddr, err = srv.StartDNS(*dnsListen)
		if err != nil {
			log.Fatalf("start OOB DNS listener: %v", err)
		}
	}

	ctrl, err := srv.StartControl(*controlListen)
	if err != nil {
		log.Fatalf("start control API: %v", err)
	}

	ready := map[string]any{
		"event":          "ready",
		"service":        "morphoobd",
		"version":        oob.Version,
		"http_listen":    httpAddr,
		"dns_listen":     dnsAddr,
		"control_listen": ctrl.Addr(),
		"base_url":       srv.BaseURL(),
		"dns_answer":     *dnsAnswer,
	}
	line, _ := json.Marshal(ready)
	fmt.Println(string(line)) // stdout: one machine-readable ready line

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Close(ctx); err != nil {
		log.Printf("shutdown: %v", err)
	}
}
