// Package metrics serves the Prometheus metrics that other packages register.
//
// Metric labels must come from a small fixed set. Never use a value from a log
// or from an agent as a label: an attacker could create endless time series.
package metrics

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"sentrix/internal/httpserver"
)

// Serve answers /metrics on addr until ctx is done. Keep addr private: there is
// no authentication.
func Serve(ctx context.Context, addr string) error {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.Handler())
	return httpserver.Run(ctx, &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
	})
}
