//go:build !go1.24

package main

import "net/http"

const http2WritesBounded = false

// boundHTTP2Writes has nothing to set before Go 1.24. A build that old does
// not time out an HTTP/2 client that stops reading its connection. The
// toolchain pinned in go.mod is newer, so its builds are not affected.
func boundHTTP2Writes(*http.Server) {}
