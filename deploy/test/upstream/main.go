// Training upstream (deploy/test/upstream): a site whose pages are the paths of the legitimate sessions of the
// set. Every other path answers 404, like a real site: the window of the behavior of the agent learns the share
// of the answers 404 of a fuzzer of paths (bhw_notfound_, docs/MODEL.md). Without the list the rest of the paths
// of a real site (its js, css, images) are answered 200 too: the pages of the legit sessions are the list.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
)

func main() {
	pathsFile := flag.String("paths", "", "the pages of the site, one path per line; every other path answers 404")
	flag.Parse()

	pages := map[string]bool{"/": true}
	if *pathsFile != "" {
		f, err := os.Open(*pathsFile)
		if err != nil {
			log.Fatalf("open %s: %v", *pathsFile, err)
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			if line != "" {
				pages[line] = true
			}
		}
		if err := scanner.Err(); err != nil {
			log.Fatalf("read %s: %v", *pathsFile, err)
		}
		f.Close()
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// the target as it came, not r.URL.Path: net/url takes the first segment of //index.php for a host. The
		// list of the pages is written by model/upstream_paths.py from the target of the same request.
		target := r.RequestURI
		if i := strings.IndexByte(target, '?'); i >= 0 {
			target = target[:i]
		}
		path, err := url.PathUnescape(target)
		if err != nil {
			path = target
		}
		if !pages[path] {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "Hostname: train-upstream\nX-Real-Ip: %s\n", r.Header.Get("X-Real-Ip"))
	})
	// The training upstream is a plain HTTP origin behind the TLS proxy of the closed test stack; it is never exposed publicly.
	log.Fatal(http.ListenAndServe(":80", handler)) // nosemgrep: go.lang.security.audit.net.use-tls.use-tls
}
