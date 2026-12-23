// A server on Go's net/http for the interoperability cases, each path one behavior.
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println(runtime.Version())
		return
	}
	mux := http.NewServeMux()
	// The content, sent back, and then what was read in a trailer.
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Trailer", "X-Read")
		w.Header().Set("X-Content-Length", strconv.FormatInt(r.ContentLength, 10))
		w.Write(body)
		w.(http.Flusher).Flush()
		w.Header().Set("X-Read", strings.TrimSpace(strconv.Itoa(len(body))+" "+r.Trailer.Get("X-Sum")))
	})
	mux.HandleFunc("/hints", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</style.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusEarlyHints)
		io.WriteString(w, "after hints")
	})
	// Answered without reading what comes.
	mux.HandleFunc("/early", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		io.WriteString(w, "no")
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 5; i++ {
			fmt.Fprintf(w, "part %d\n", i)
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	})
	// The connection is dropped inside the content.
	mux.HandleFunc("/cut", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		io.WriteString(w, "not a thousand")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	// A redirect to `u` with `status`.
	mux.HandleFunc("/to", func(w http.ResponseWriter, r *http.Request) {
		status, _ := strconv.Atoi(r.URL.Query().Get("status"))
		w.Header().Set("Location", r.URL.Query().Get("u"))
		w.WriteHeader(status)
	})
	// How a request arrived.
	said := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h := r.Header
		fmt.Fprintf(w, "%s %s auth=%q cookie=%q referer=%q type=%q content=%q", r.Method, r.URL.RequestURI(),
			h.Get("Authorization"), h.Get("Cookie"), h.Get("Referer"), h.Get("Content-Type"), body)
	}
	mux.HandleFunc("/said", said)
	mux.HandleFunc("/dir/said", said)
	named := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", runtime.Version())
		mux.ServeHTTP(w, r)
	})
	go func() {
		fmt.Fprintln(os.Stderr, http.ListenAndServe("127.0.0.1:"+os.Args[5], named))
		os.Exit(1)
	}()
	go func() {
		fmt.Fprintln(os.Stderr, http.ListenAndServeTLS(
			"127.0.0.1:"+os.Args[2], os.Args[3], os.Args[4], named))
		os.Exit(1)
	}()
	fmt.Fprintln(os.Stderr, http.ListenAndServe("127.0.0.1:"+os.Args[1], named))
	os.Exit(1)
}
