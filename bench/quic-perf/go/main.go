// The perf workload (see apps/perf.zig) on quic-go.
package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"time"

	"github.com/quic-go/quic-go"
)

const alpn = "perf"

// quic-zig's defaults, fixed so no implementation autotunes past the others.
var conf = &quic.Config{
	InitialStreamReceiveWindow:     6 << 20,
	MaxStreamReceiveWindow:         6 << 20,
	InitialConnectionReceiveWindow: 16 << 20,
	MaxConnectionReceiveWindow:     16 << 20,
	MaxIncomingStreams:             100,
	MaxIdleTimeout:                 30 * time.Second,
}

var chunk = func() []byte {
	b := make([]byte, 64<<10)
	for i := range b {
		b[i] = 0x5a
	}
	return b
}()

func serve(addr, cert, key string) {
	c, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := quic.ListenAddr(addr, &tls.Config{Certificates: []tls.Certificate{c}, NextProtos: []string{alpn}}, conf)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Fprintln(os.Stderr, "listening on", addr)
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			for {
				s, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go respond(s)
			}
		}()
	}
}

func respond(s *quic.Stream) {
	defer s.Close()
	var hdr [8]byte
	if _, err := io.ReadFull(s, hdr[:]); err != nil {
		return
	}
	if _, err := io.Copy(io.Discard, s); err != nil {
		return
	}
	left := binary.BigEndian.Uint64(hdr[:])
	for left > 0 {
		n := min(left, uint64(len(chunk)))
		if _, err := s.Write(chunk[:n]); err != nil {
			return
		}
		left -= n
	}
}

func request(conn *quic.Conn, want, upload uint64, buf []byte) {
	s, err := conn.OpenStreamSync(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	var hdr [8]byte
	binary.BigEndian.PutUint64(hdr[:], want)
	if _, err := s.Write(hdr[:]); err != nil {
		log.Fatal(err)
	}
	for upload > 0 {
		n := min(upload, uint64(len(chunk)))
		if _, err := s.Write(chunk[:n]); err != nil {
			log.Fatal(err)
		}
		upload -= n
	}
	s.Close()
	var got uint64
	for {
		n, err := s.Read(buf)
		got += uint64(n)
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Fatal(err)
		}
	}
	if got != want {
		log.Fatalf("got %d of %d bytes", got, want)
	}
}

func report(workload string, samples []float64, sum, secs float64, hs int64) {
	sort.Float64s(samples)
	n := float64(len(samples))
	p := func(q float64) float64 { return samples[int(float64(len(samples)-1)*q)] }
	fmt.Printf("{\"impl\":\"quic-go\",\"workload\":\"%s\",\"count\":%d,\"rps\":%.0f,\"mean_us\":%.1f,\"p50_us\":%.1f,\"p90_us\":%.1f,\"p99_us\":%.1f,\"handshake_us\":%d}\n",
		workload, len(samples), n/secs, sum/n, p(0.5), p(0.9), p(0.99), hs)
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("perf server|client")
	}
	role := os.Args[1]
	fs := flag.NewFlagSet(role, flag.ExitOnError)
	host := fs.String("addr", "127.0.0.1", "")
	port := fs.Int("port", 4433, "")
	cert := fs.String("cert", "interop/certs/server.crt", "")
	key := fs.String("key", "interop/certs/server.key", "")
	workload := fs.String("workload", "download", "")
	mb := fs.Uint64("mb", 256, "")
	count := fs.Int("count", 10000, "")
	resp := fs.Uint64("resp", 64, "")
	dump := fs.String("dump", "", "")
	fs.Parse(os.Args[2:])
	addr := fmt.Sprintf("%s:%d", *host, *port)

	if role == "server" {
		serve(addr, *cert, *key)
	}

	tlsConf := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{alpn}}
	if *workload == "handshake" {
		samples := make([]float64, *count)
		var sum float64
		for i := range samples {
			t := time.Now()
			conn, err := quic.DialAddr(context.Background(), addr, tlsConf, conf)
			if err != nil {
				log.Fatal(err)
			}
			samples[i] = float64(time.Since(t).Nanoseconds()) / 1000
			sum += samples[i]
			conn.CloseWithError(0, "")
		}
		report("handshake", samples, sum, sum/1e6, 0)
		return
	}
	t0 := time.Now()
	conn, err := quic.DialAddr(context.Background(), addr, tlsConf, conf)
	if err != nil {
		log.Fatal(err)
	}
	hs := time.Since(t0).Microseconds()
	buf := make([]byte, 64<<10)
	start := time.Now()
	switch *workload {
	case "download", "upload":
		if *workload == "download" {
			request(conn, *mb<<20, 0, buf)
		} else {
			request(conn, 0, *mb<<20, buf)
		}
		secs := time.Since(start).Seconds()
		fmt.Printf("{\"impl\":\"quic-go\",\"workload\":\"%s\",\"mb\":%d,\"secs\":%.4f,\"mbps\":%.1f,\"handshake_us\":%d}\n",
			*workload, *mb, secs, float64(*mb<<20)*8/1e6/secs, hs)
	case "rr":
		samples := make([]float64, *count)
		var sum float64
		for i := range samples {
			t := time.Now()
			request(conn, *resp, 0, buf)
			samples[i] = float64(time.Since(t).Nanoseconds()) / 1000
			sum += samples[i]
		}
		secs := time.Since(start).Seconds()
		if *dump != "" {
			var text []byte
			for _, v := range samples {
				text = fmt.Appendf(text, "%d\n", int64(v*1000))
			}
			os.WriteFile(*dump, text, 0o644)
		}
		report("rr", samples, sum, secs, hs)
	default:
		log.Fatal("--workload download|upload|rr|handshake")
	}
	conn.CloseWithError(0, "")
}
