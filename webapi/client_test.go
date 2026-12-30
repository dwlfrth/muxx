package webapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A message's text and HTML of 1 MB each are over 3 MB as JSON when they need
// escaping: the client refused such a response.
func TestClientLargeResponse(t *testing.T) {
	text := strings.Repeat("\x01", 1024*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(MessageGetResult{Message: Message{Text: text, HTML: text}})
	}))
	defer srv.Close()
	resp, err := Client{BaseURL: srv.URL + "/"}.MessageGet(context.Background(), MessageGetRequest{MsgID: 1})
	if err != nil || resp.Message.Text != text || resp.Message.HTML != text {
		t.Fatalf("got error %v, text of %d bytes, expected the whole response", err, len(resp.Message.Text))
	}
}
