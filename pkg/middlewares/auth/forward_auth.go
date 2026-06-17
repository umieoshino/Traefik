package auth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/opentracing/opentracing-go"
	"github.com/traefik/traefik/v2/pkg/config/dynamic"
	"github.com/traefik/traefik/v2/pkg/log"
	"github.com/traefik/traefik/v2/pkg/middlewares"
	"github.com/traefik/traefik/v2/pkg/tracing"
	"github.com/vulcand/oxy/v2/utils"
)

const (
	forwardAuthHeader = "X-Forwarded-Auth"
)

type forwardAuth struct {
	next                http.Handler
	address             string
	authResponseHeaders []string
	authRequestHeaders  []string
	trustHeaders        bool
	client              *http.Client
	name                string
	tls                 *dynamic.ClientTLS
	headerRemoved       bool
}

// NewForwardAuth creates a forwardAuth middleware.
func NewForwardAuth(ctx context.Context, next http.Handler, config dynamic.ForwardAuth, name string) (http.Handler, error) {
	logger := log.FromContext(middlewares.GetLoggerContext(ctx, name, "ForwardAuth"))
	logger.Debug("Creating middleware")

	fa := &forwardAuth{
		next:                next,
		address:             config.Address,
		authResponseHeaders: config.AuthResponseHeaders,
		authRequestHeaders:  config.AuthRequestHeaders,
		trustHeaders:        config.TrustHeaders,
		name:                name,
		tls:                 config.TLS,
	}

	if config.TLS != nil {
		tlsConfig, err := config.TLS.CreateTLSConfig(ctx)
		if err != nil {
			return nil, err
		}

		tr := utils.NewDefaultTransport()
		tr.TLSClientConfig = tlsConfig
		fa.client = &http.Client{
			Transport: tr,
		}
	} else {
		fa.client = &http.Client{
			Transport: utils.NewDefaultTransport(),
		}
	}

	if len(fa.authResponseHeaders) > 0 {
		fa.headerRemoved = true
	}

	return fa, nil
}

func (f *forwardAuth) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	logger := log.FromContext(middlewares.GetLoggerContext(req.Context(), f.name, "ForwardAuth"))

	req = req.Clone(req.Context())

	if f.headerRemoved {
		for _, headerName := range f.authResponseHeaders {
			req.Header.Del(headerName)
		}
		if f.trustHeaders {
			req.Header.Del(xForwardedFor)
		}
	}

	ctx := req.Context()
	if tracing.IsEnabled() {
		var span opentracing.Span
		span, ctx = tracing.StartSpan(ctx, f.name, opentracing.Tags{
			"component": "middleware",
			"type":      "forwardauth",
		})
		defer span.Finish()
	}

	forwardReq, err := http.NewRequestWithContext(ctx, http.MethodGet, f.address, nil)
	if err != nil {
		logger.Debugf("Error calling %s: %s", f.address, err.Error())
		rw.WriteHeader(http.StatusInternalServerError)
		return
	}

	writeHeader(req.Header, forwardReq.Header, f.trustHeaders, f.authRequestHeaders)

	forwardResponse, err := f.client.Do(forwardReq)
	if err != nil {
		logger.Debugf("Error calling %s: %s", f.address, err.Error())
		rw.WriteHeader(http.StatusInternalServerError)
		return
	}

	defer forwardResponse.Body.Close()

	if forwardResponse.StatusCode >= http.StatusOK && forwardResponse.StatusCode < http.StatusMultipleChoices {
		for _, headerName := range f.authResponseHeaders {
			req.Header.Del(headerName)
			if headerVal := forwardResponse.Header.Get(headerName); headerVal != "" {
				req.Header.Set(headerName, headerVal)
			}
		}

		if f.trustHeaders {
			if clientIP := forwardResponse.Header.Get(xForwardedFor); clientIP != "" {
				req.Header.Set(xForwardedFor, clientIP)
			}
		}

		f.next.ServeHTTP(rw, req)
		return
	}

	body, err := io.ReadAll(forwardResponse.Body)
	if err != nil {
		logger.Debugf("Error reading body: %s", err.Error())
		rw.WriteHeader(http.StatusInternalServerError)
		return
	}

	for k, v := range forwardResponse.Header {
		for _, vd := range v {
			rw.Header().Add(k, vd)
		}
	}

	rw.WriteHeader(forwardResponse.StatusCode)
	_, err = rw.Write(body)
	if err != nil {
		logger.Debugf("Error writing body: %s", err.Error())
	}
}

func writeHeader(reqHeader, forwardHeader http.Header, trustHeaders bool, authRequestHeaders []string) {
	utils.CopyHeaders(forwardHeader, reqHeader)

	if !trustHeaders {
		forwardHeader.Del(xForwardedFor)
		forwardHeader.Del(xForwardedHost)
		forwardHeader.Del(xForwardedPort)
		forwardHeader.Del(xForwardedProto)
		forwardHeader.Del(xForwardedServer)
		forwardHeader.Del(xRealIP)
	}

	if len(authRequestHeaders) > 0 {
		for k := range forwardHeader {
			if !containsHeader(authRequestHeaders, k) {
				forwardHeader.Del(k)
			}
		}
	}
}

func containsHeader(headers []string, header string) bool {
	for _, h := range headers {
		if strings.EqualFold(h, header) {
			return true
		}
	}
	return false
}
