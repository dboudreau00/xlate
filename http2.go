//go:build go1.24

package main

import "net/http"

// http2WritesBounded says that this build closes an HTTP/2 connection whose
// client has stopped reading it.
const http2WritesBounded = true

// boundHTTP2Writes is the HTTP/2 half of armWrite. The deadline there resets
// one stream, and the reset has to be written as well: a client that has
// stopped reading the connection itself never lets it out, and the handler
// would wait for ever. This closes such a connection. (The field is newer than
// the language version in go.mod, hence the build line above.)
func boundHTTP2Writes(hs *http.Server) {
	hs.HTTP2 = &http.HTTP2Config{WriteByteTimeout: responseWriteTimeout}
}
