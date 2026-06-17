package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v2/pkg/config/dynamic"
)

func TestForwardAuthNoHeaderLeak(t *testing.T) {
	authServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.Header().Set("X-Auth-User", "admin")
		rw.WriteHeader(http.StatusOK)
	}))
	defer authServer.Close()

	var requestHeaders []http.Header
	nextHandler := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		hdr := make(http.Header)
		for k, v := range req.Header {
			hdr[k] = v
		}
		requestHeaders = append(requestHeaders, hdr)
		rw.WriteHeader(http.StatusServiceUnavailable)
	})

	fa, err := NewForwardAuth(context.Background(), nextHandler, dynamic.ForwardAuth{
		Address:             authServer.URL,
		AuthResponseHeaders: []string{"X-Auth-User"},
	}, "authTest")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "http://example.com", nil)

	// First attempt
	rw1 := httptest.NewRecorder()
	fa.ServeHTTP(rw1, req)

	// Second attempt (simulating a retry with the same request object)
	rw2 := httptest.NewRecorder()
	fa.ServeHTTP(rw2, req)

	// Verify that the original request headers were not mutated
	assert.Empty(t, req.Header.Get("X-Auth-User"), "Original request headers should not be mutated")

	// Verify that each attempt received the header, but they didn't accumulate or leak into the original request
	require.Len(t, requestHeaders, 2)
	assert.Equal(t, "admin", requestHeaders[0].Get("X-Auth-User"))
	assert.Equal(t, "admin", requestHeaders[1].Get("X-Auth-User"))
}
