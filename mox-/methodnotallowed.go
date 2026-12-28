package mox

import (
	"net/http"
	"strings"
)

// MethodNotAllowed writes a 405 response with the methods that are allowed, e.g.
// "GET, HEAD".
func MethodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow) // ../rfc/9110:4724
	http.Error(w, "405 - method not allowed - use "+strings.ToLower(allow), http.StatusMethodNotAllowed)
}
