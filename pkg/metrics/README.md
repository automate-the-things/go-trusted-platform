# Metrics Package

The `metrics` package defines Prometheus metrics for the SDN, certificates, the
HTTP and gRPC APIs, the daemon, the TPM and storage, and a collector that
serves them over HTTP. It is a library: `platformd` does not start the
collector.

## Quick Start

```go
package main

import (
	"context"
	"log"

	"github.com/jeremyhahn/go-trusted-platform/pkg/metrics"
)

func main() {
	config := metrics.DefaultConfig()
	config.Port = 9090

	collector, err := metrics.NewCollector(config)
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	if err := collector.Start(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = collector.Stop(ctx) }()

	m := collector.Metrics()

	// Labels: port_id, from_state, to_state, bridge
	m.SDNPortStateChanges.WithLabelValues("port1", "unauthorized", "authorized", "br0").Inc()
	// Labels: bridge, table, priority, status
	m.SDNFlowInstallations.WithLabelValues("br0", "0", "100", "success").Inc()
	// Labels: ca, type, status
	m.CertEnrollments.WithLabelValues("root-ca", "tls-server", "success").Inc()
	// Labels: operation, ca
	m.CertOperationDuration.WithLabelValues("enroll", "root-ca").Observe(2.5)
	// Labels: method, path, status
	m.HTTPRequests.WithLabelValues("GET", "/api/v1/status", "200").Inc()
	// Labels: method, path
	m.HTTPRequestDuration.WithLabelValues("GET", "/api/v1/status").Observe(0.025)
}
```

The collector serves the metrics at `Config.Path` and a health check at
`/health`. `Collector.Handler` returns the metrics handler for use in another
HTTP server.

## Configuration

Start from `DefaultConfig()` and change the fields you need: it also sets the
histogram buckets.

| Field | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | When false, `New` and `NewCollector` return `ErrMetricsNotEnabled` |
| `Namespace` | `trusted_platform` | Prefix of every metric name |
| `Host`, `Port` | `localhost`, `9090` | Listen address |
| `Path` | `/metrics` | Metrics endpoint |
| `CollectInterval` | 15 s | How often the system metrics are refreshed; at least 1 s |
| `EnableRuntimeMetrics` | `true` | Go runtime metrics |
| `EnableProcessMetrics` | `true` | Process metrics |
| `BucketDefaults` | `DefaultHistogramBuckets()` | Histogram buckets for latency, size and duration |
| `Labels` | none | Constant labels on every metric |

## Metrics Categories

### SDN Metrics

Port state management and OpenFlow rule operations:

- `trusted_platform_sdn_port_state_changes_total` - Port state transitions
- `trusted_platform_sdn_flow_installations_total` - Flow rule installations
- `trusted_platform_sdn_flow_deletions_total` - Flow rule deletions
- `trusted_platform_sdn_flow_errors_total` - Flow operation errors
- `trusted_platform_sdn_flow_operation_duration_seconds` - Flow operation latency
- `trusted_platform_sdn_active_ports` - Currently active ports
- `trusted_platform_sdn_active_flows` - Currently active flows
- `trusted_platform_sdn_policy_evaluations_total` - Policy evaluation count
- `trusted_platform_sdn_auth_attempts_total` - Port authentication attempts
- `trusted_platform_sdn_quarantined_ports` - Quarantined port count

### Certificate Metrics

PKI and certificate lifecycle operations:

- `trusted_platform_certificate_enrollments_total` - Certificate enrollments
- `trusted_platform_certificate_revocations_total` - Certificate revocations
- `trusted_platform_certificate_renewals_total` - Certificate renewals
- `trusted_platform_certificate_validations_total` - Certificate validations
- `trusted_platform_certificate_operation_duration_seconds` - Operation latency
- `trusted_platform_certificate_expiring_soon` - Certs expiring within 30 days
- `trusted_platform_certificate_active_count` - Active certificates by type
- `trusted_platform_certificate_issuance_errors_total` - Issuance errors
- `trusted_platform_certificate_chain_depth` - Certificate chain depth distribution

### API Metrics

HTTP and gRPC request metrics:

- `trusted_platform_http_requests_total` - HTTP request count
- `trusted_platform_http_request_duration_seconds` - HTTP request latency
- `trusted_platform_http_request_size_bytes` - HTTP request size
- `trusted_platform_http_response_size_bytes` - HTTP response size
- `trusted_platform_http_active_requests` - Active HTTP requests
- `trusted_platform_http_errors_total` - HTTP errors
- `trusted_platform_grpc_requests_total` - gRPC request count
- `trusted_platform_grpc_request_duration_seconds` - gRPC request latency
- `trusted_platform_grpc_stream_messages_total` - gRPC stream messages
- `trusted_platform_grpc_active_streams` - Active gRPC streams

### System Metrics

Daemon health and resource usage:

- `trusted_platform_system_uptime_seconds` - Daemon uptime
- `trusted_platform_system_start_time_seconds` - Daemon start timestamp
- `trusted_platform_system_service_status` - Service running status (1=running, 0=stopped)
- `trusted_platform_system_goroutines` - Goroutine count
- `trusted_platform_system_memory_bytes` - Memory usage by type
- `trusted_platform_system_cpu_usage_percent` - CPU usage (the collector does not set it)
- `trusted_platform_system_open_fds` - Open file descriptors (always 0; use `process_open_fds`)
- `trusted_platform_system_database_connections` - Database connection pool stats
- `trusted_platform_system_cache_operations_total` - Cache hit/miss count
- `trusted_platform_system_errors_total` - System errors by component

### TPM Metrics

TPM operation tracking:

- `trusted_platform_tpm_operations_total` - TPM operations by type
- `trusted_platform_tpm_operation_duration_seconds` - TPM operation latency
- `trusted_platform_tpm_errors_total` - TPM errors
- `trusted_platform_tpm_quote_verifications_total` - Quote verification results

### Storage Metrics

Storage backend operations:

- `trusted_platform_storage_operations_total` - Storage operations (get/put/delete)
- `trusted_platform_storage_size_bytes` - Storage size by backend
- `trusted_platform_storage_latency_seconds` - Storage operation latency

## Integration Examples

### With an HTTP Server

The examples below are helper functions of the caller. Each takes the
`*metrics.Metrics` that `collector.Metrics()` returns.

```go
import (
    "net/http"
    "strconv"
    "time"

    "github.com/jeremyhahn/go-trusted-platform/pkg/metrics"
)

// responseRecorder keeps the status and the size of a response.
type responseRecorder struct {
    http.ResponseWriter
    status int
    bytes  int
}

func (r *responseRecorder) WriteHeader(status int) {
    r.status = status
    r.ResponseWriter.WriteHeader(status)
}

func (r *responseRecorder) Write(p []byte) (int, error) {
    n, err := r.ResponseWriter.Write(p)
    r.bytes += n
    return n, err
}

func metricsMiddleware(m *metrics.Metrics, next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        start := time.Now()

        // Count active requests
        m.HTTPActiveRequests.Inc()
        defer m.HTTPActiveRequests.Dec()

        // Wrap the response writer to capture the status and the size
        rec := &responseRecorder{ResponseWriter: w, status: http.StatusOK}
        next.ServeHTTP(rec, r)

        // Record metrics
        duration := time.Since(start).Seconds()
        status := strconv.Itoa(rec.status)

        m.HTTPRequests.WithLabelValues(r.Method, r.URL.Path, status).Inc()
        m.HTTPRequestDuration.WithLabelValues(r.Method, r.URL.Path).Observe(duration)
        if r.ContentLength >= 0 { // -1 means the size is unknown
            m.HTTPRequestSize.WithLabelValues(r.Method, r.URL.Path).Observe(float64(r.ContentLength))
        }
        m.HTTPResponseSize.WithLabelValues(r.Method, r.URL.Path).Observe(float64(rec.bytes))
    })
}
```

### With SDN Operations

```go
import (
    "strconv"
    "time"

    "github.com/jeremyhahn/go-trusted-platform/pkg/metrics"
)

func recordPortState(m *metrics.Metrics, portID, from, to, bridge string) {
    m.SDNPortStateChanges.WithLabelValues(portID, from, to, bridge).Inc()
}

// recordFlowInstall runs install and records its duration and result.
func recordFlowInstall(m *metrics.Metrics, bridge string, table, priority int, install func() error) error {
    start := time.Now()
    err := install()

    // Record duration
    m.SDNFlowDuration.WithLabelValues("install", bridge).Observe(time.Since(start).Seconds())

    // Record result
    status := "success"
    if err != nil {
        status = "failure"
        m.SDNFlowErrors.WithLabelValues("install", "error", bridge).Inc()
    }
    m.SDNFlowInstallations.WithLabelValues(
        bridge,
        strconv.Itoa(table),
        strconv.Itoa(priority),
        status,
    ).Inc()

    return err
}
```

### With Certificate Authority

```go
import (
    "time"

    "github.com/jeremyhahn/go-trusted-platform/pkg/metrics"
)

// recordEnrollment runs enroll and records its duration and result.
func recordEnrollment(m *metrics.Metrics, caName, certType string, enroll func() error) error {
    start := time.Now()
    err := enroll()

    // Record duration
    m.CertOperationDuration.WithLabelValues("enroll", caName).Observe(time.Since(start).Seconds())

    // Record result
    status := "success"
    if err != nil {
        status = "failure"
        m.CertIssuanceErrors.WithLabelValues(caName, "enrollment_failed").Inc()
    }
    m.CertEnrollments.WithLabelValues(caName, certType, status).Inc()

    return err
}
```

## Prometheus Configuration

Example Prometheus scrape configuration:

```yaml
scrape_configs:
  - job_name: 'trusted_platform'
    scrape_interval: 15s
    static_configs:
      - targets: ['localhost:9090']
        labels:
          service: 'platformd'
          environment: 'production'
```

## Grafana Dashboards

Example dashboard queries:

### SDN Flow Installation Rate
```promql
rate(trusted_platform_sdn_flow_installations_total[5m])
```

### Certificate Enrollment Success Rate
```promql
rate(trusted_platform_certificate_enrollments_total{status="success"}[5m]) /
rate(trusted_platform_certificate_enrollments_total[5m])
```

### API Request Latency (p95)
```promql
histogram_quantile(0.95,
  rate(trusted_platform_http_request_duration_seconds_bucket[5m])
)
```

### Memory Usage
```promql
trusted_platform_system_memory_bytes{type="heap_alloc"}
```

## Error Handling

The errors are typed. A disabled configuration is reported when the collector
is created, not when it starts:

```go
collector, err := metrics.NewCollector(config)
var disabled metrics.ErrMetricsNotEnabled
if errors.As(err, &disabled) {
	return nil // metrics are switched off
}
if err != nil {
	return err
}
```

`Start` returns an error when the listen address cannot be bound.

## Testing

```bash
make test-pkg PKG=./pkg/metrics/ TESTFLAGS='-cover'
```
