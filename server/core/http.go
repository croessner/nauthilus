// Copyright (C) 2024 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/conncause"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/custom"
	"github.com/croessner/nauthilus/v4/server/log/level"
	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"
	mdcors "github.com/croessner/nauthilus/v4/server/middleware/cors"
	mdlimit "github.com/croessner/nauthilus/v4/server/middleware/limit"
	mdlog "github.com/croessner/nauthilus/v4/server/middleware/logging"
	"github.com/croessner/nauthilus/v4/server/middleware/securityheaders"
	"github.com/croessner/nauthilus/v4/server/monitoring"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	approuter "github.com/croessner/nauthilus/v4/server/router"
	"github.com/croessner/nauthilus/v4/server/tenancy"
	"github.com/croessner/nauthilus/v4/server/util"

	"github.com/gin-contrib/pprof"
	"github.com/gin-gonic/gin"
	"github.com/pires/go-proxyproto"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.opentelemetry.io/otel"
	"golang.org/x/net/http2"
)

// HTTPDeps describes the exported HTTPDeps type.
type HTTPDeps struct {
	Cfg            config.File
	Logger         *slog.Logger
	Env            config.Environment
	Redis          rediscli.Client
	AccountCache   *accountcache.Manager
	RouteArtifacts *RouteArtifacts
	// RequestLimit is the concurrency budget shared with the gRPC authority; nil creates an HTTP-only one.
	RequestLimit *mdlimit.Counter
	// RateLimit is the per-client-IP rate limiter shared with backchannel caller authentication; nil creates one.
	RateLimit *mdlimit.IPRateLimiter
}

// DefaultBootstrap wires the existing bootstrapping functions.
type DefaultBootstrap struct {
	cfg          config.File
	logger       *slog.Logger
	env          config.Environment
	redis        rediscli.Client
	accountCache *accountcache.Manager
}

// NewDefaultBootstrap provides the exported NewDefaultBootstrap function.
func NewDefaultBootstrap(deps HTTPDeps) DefaultBootstrap {
	return DefaultBootstrap{cfg: deps.Cfg, logger: deps.Logger, env: deps.Env, redis: deps.Redis, accountCache: deps.AccountCache}
}

// InitGinLogging configures Gin's writers to use the project's logger and sets
// Gin mode (release/debug) and color output based on configuration.
func (b DefaultBootstrap) InitGinLogging() {
	gin.DefaultWriter = io.MultiWriter(&customWriter{logger: b.logger, lvl: slog.LevelDebug})
	gin.DefaultErrorWriter = io.MultiWriter(&customWriter{logger: b.logger, lvl: slog.LevelError})

	SetGinMode(b.cfg)

	gin.DisableConsoleColor()
}

// SetGinMode selects Gin's release mode unless the configured log level is debug. The first gin.New
// prints Gin's debug-mode warning, so startup calls this as soon as the configuration is loaded, before
// any component builds an engine.
func SetGinMode(cfg config.File) {
	if cfg == nil || cfg.GetServer().GetLog().GetLogLevel() != definitions.LogLevelDebug {
		gin.SetMode(gin.ReleaseMode)
	}
}

// DefaultRouterComposer builds the gin.Engine and registers routes/middlewares in the exact order.
type DefaultRouterComposer struct {
	cfg            config.File
	logger         *slog.Logger
	env            config.Environment
	redis          rediscli.Client
	accountCache   *accountcache.Manager
	routeArtifacts *RouteArtifacts
	requestLimit   *mdlimit.Counter
	rateLimit      *mdlimit.IPRateLimiter
	// listener restricts the composed engine to the route groups of one listener; nil serves every role.
	listener *config.HTTPListener
}

// NewDefaultRouterComposer provides the exported NewDefaultRouterComposer function.
func NewDefaultRouterComposer(deps HTTPDeps) DefaultRouterComposer {
	return DefaultRouterComposer{
		cfg: deps.Cfg, logger: deps.Logger, env: deps.Env, redis: deps.Redis,
		accountCache: deps.AccountCache, routeArtifacts: deps.RouteArtifacts, requestLimit: deps.RequestLimit,
		rateLimit: deps.RateLimit,
	}
}

// ForListener returns a composer whose engines serve only the route groups of listener.
func (c DefaultRouterComposer) ForListener(listener *config.HTTPListener) RouterComposer {
	c.listener = listener

	return c
}

// serves reports whether the composed engine serves the given listener role.
func (c DefaultRouterComposer) serves(role string) bool {
	return c.listener == nil || c.listener.HasRole(role)
}

// ComposeEngine creates a fresh gin.Engine without any default middleware.
// This mirrors the legacy code which constructed the engine explicitly and
// enables ContextWithFallback so gin.Context behaves consistently as a
// context.Context with respect to Deadline/Done/Err/Value fallbacks.
func (c DefaultRouterComposer) ComposeEngine() *gin.Engine {
	mdauth.SetProtectMiddleware(func(cfg config.File, logger *slog.Logger) gin.HandlerFunc {
		return ProtectEndpointMiddleware(cfg, logger)
	})

	return gin.New(func(e *gin.Engine) {
		e.ContextWithFallback = true
	})
}

// ApplyEarlyMiddlewares registers pprof (if enabled), the concurrency limiter,
// and the structured logging middleware. The order is preserved as in the legacy code.
func (c DefaultRouterComposer) ApplyEarlyMiddlewares(r *gin.Engine) {
	if c.cfg.GetServer().GetInsights().IsPprofEnabled() && c.serves(config.HTTPListenerRolePprof) {
		pprof.Register(r)
	}

	mw := c.cfg.GetServer().GetMiddlewares()

	if mw.IsLimitEnabled() {
		limitCounter := c.requestLimit
		if limitCounter == nil {
			limitCounter = mdlimit.NewLimitCounter(c.cfg.GetServer().GetMaxConcurrentRequests())
		}

		r.Use(limitCounter.MiddlewareWithLogger(c.logger))
	}

	if mw.IsRateEnabled() {
		rateLimiter := c.rateLimit
		if rateLimiter == nil {
			rateLimiter = mdlimit.NewIPRateLimiterFromConfig(c.cfg)
		}

		r.Use(rateLimiter.Middleware())
	}

	// Install the response-finalization boundary outside tracing so accepted
	// post-actions start only after the server span has ended and headers are committed.
	r.Use(postActionResponseCompletionMiddleware())

	// Tracing middleware (OpenTelemetry) – enabled if observability.tracing.enabled is true
	// and not disabled via runtime.servers.http.disabled_endpoints.tracing
	if c.cfg.GetServer().GetInsights().IsTracingEnabled() {
		tr := c.cfg.GetServer().GetInsights().GetTracing()

		service := monitoring.ResolveServiceName(tr.GetServiceName(), c.cfg.GetServer().GetInstanceName(), "nauthilus-server")

		// Attach OpenTelemetry Gin middleware with explicit provider/propagators and a
		// stable span name formatter (METHOD + route pattern) to simplify querying.
		r.Use(otelgin.Middleware(
			service,
			otelgin.WithTracerProvider(otel.GetTracerProvider()),
			otelgin.WithPropagators(otel.GetTextMapPropagator()),
			otelgin.WithSpanNameFormatter(func(c *gin.Context) string {
				path := c.FullPath()
				if path == "" {
					path = c.Request.URL.Path
				}

				return c.Request.Method + " " + path
			}),
		))

		// Log explicitly that the Gin OpenTelemetry middleware has been attached.
		// This helps diagnose situations where server spans are not visible in the backend.
		level.Info(c.logger).Log(
			definitions.LogKeyMsg, "Gin OpenTelemetry tracing middleware attached",
			"service", service,
		)
	}

	if mw.IsLoggingEnabled() {
		r.Use(mdlog.LoggerMiddlewareWithConfig(c.logger, c.cfg))
	}
}

// ApplyCoreMiddlewares configures the router builder to add recovery, trusted
// proxies, request decompression, response compression, and metrics middleware
// in the same order as before.
func (c DefaultRouterComposer) ApplyCoreMiddlewares(r *gin.Engine) {
	rb := approuter.NewRouter(c.cfg, c.routeArtifacts)
	rb.Engine = r

	mw := c.cfg.GetServer().GetMiddlewares()

	if mw.IsRecoveryEnabled() {
		rb.WithRecovery()
	}

	if mw.IsTrustedProxiesEnabled() {
		rb.WithTrustedProxies()
	}

	r.Use(mdcors.New(mdcors.MiddlewareConfig{Config: c.cfg}).Handler())

	if mw.IsRequestDecompressionEnabled() {
		rb.WithRequestDecompression()
	}

	if mw.IsResponseCompressionEnabled() {
		rb.WithResponseCompression()
	}

	if mw.IsMetricsEnabled() {
		rb.WithMetricsMiddleware()
	}
}

// RegisterRoutes wires health and metrics routes, then (if enabled) the frontend
// routes (IDP) and finally the backchannel routes. Route groups whose listener role
// the engine does not serve are skipped. The order is kept to preserve exact
// behavior of the legacy implementation.
func (c DefaultRouterComposer) RegisterRoutes(r *gin.Engine,
	setupHealth func(*gin.Engine),
	setupMetrics func(*gin.Engine),
	setupIDP func(*gin.Engine),
	setupBackchannel func(*gin.Engine),
) {
	if setupHealth != nil && c.serves(config.HTTPListenerRoleHealth) {
		setupHealth(r)
	}

	if setupMetrics != nil && c.serves(config.HTTPListenerRoleMetrics) {
		setupMetrics(r)
	}

	rb := approuter.NewRouter(c.cfg, c.routeArtifacts)
	rb.Engine = r

	if c.serves(config.HTTPListenerRoleIDP) || c.serves(config.HTTPListenerRoleAuth) {
		rb.WithSecurityTxt()
	}

	if c.cfg.GetServer().Frontend.Enabled && c.serves(config.HTTPListenerRoleIDP) {
		c.registerFrontend(r, rb, setupIDP)
	}

	serveAuth := c.serves(config.HTTPListenerRoleAuth)
	if serveAuth {
		rb.WithBackchannel(setupBackchannel)
	}

	r.NoRoute(func(ctx *gin.Context) {
		// Custom hook aliases belong to the auth role; engines without it never dispatch them.
		if serveAuth && custom.DispatchAlias(ctx) {
			return
		}

		// Strict hosts: what an unclaimed host reaches beyond the host-independent route groups is misdirected.
		if scope, _ := tenancy.ScopeFrom(ctx); scope.Misdirected {
			ctx.String(http.StatusMisdirectedRequest, http.StatusText(http.StatusMisdirectedRequest))

			return
		}

		if util.IsAPIV1Path(ctx.Request.URL.Path) {
			ctx.Status(http.StatusNotFound)

			return
		}

		ctx.String(http.StatusNotFound, "404 - Page Not Found")
	})
}

// registerFrontend installs the sealed templates and the IdP routes of an engine with the idp role.
func (c DefaultRouterComposer) registerFrontend(r *gin.Engine, rb *approuter.Router, setupIDP func(*gin.Engine)) {
	if c.routeArtifacts == nil {
		panic("prepared frontend route artifacts are unavailable")
	}

	templates, err := c.routeArtifacts.FrontendTemplates()
	if err != nil {
		panic(err)
	}

	r.SetHTMLTemplate(templates)

	if setupIDP != nil {
		rb.WithIDPOpenAPI()
	}

	rb.WithFrontend(setupIDP)
}

// defaultTemplateFuncMap returns the template helpers required by frontend HTML templates.
func defaultTemplateFuncMap() template.FuncMap {
	return template.FuncMap{
		"int": func(v any) int {
			switch x := v.(type) {
			case int:
				return x
			case int32:
				return int(x)
			case int64:
				return int(x)
			case float32:
				return int(x)
			case float64:
				return int(x)
			default:
				return 0
			}
		},
		"upper": func(s string) string {
			return strings.ToUpper(s)
		},
		"cspNonce": func(data any) string {
			return securityheaders.NonceFromTemplateData(data)
		},
	}
}

// DefaultHTTPServerFactory builds http.Server and configures HTTP/2 settings.
type DefaultHTTPServerFactory struct {
	cfg    config.File
	logger *slog.Logger
	env    config.Environment
	redis  rediscli.Client
}

// NewDefaultHTTPServerFactory provides the exported NewDefaultHTTPServerFactory function.
func NewDefaultHTTPServerFactory(deps HTTPDeps) DefaultHTTPServerFactory {
	return DefaultHTTPServerFactory{cfg: deps.Cfg, logger: deps.Logger, env: deps.Env, redis: deps.Redis}
}

// New constructs a configured *http.Server* for one listener address with HTTP/2 enabled and sensible
// timeouts. Idle timeout honors the configured keep-alive settings.
func (f DefaultHTTPServerFactory) New(handler http.Handler, address string) *http.Server {
	keepAliveConfig := f.cfg.GetServer().GetKeepAlive()

	idleTimeout := time.Minute
	if keepAliveConfig.IsEnabled() && keepAliveConfig.GetTimeout() > 0 {
		idleTimeout = keepAliveConfig.GetTimeout()
	}

	// Custom HTTP/2 server with optimized settings
	h2Server := &http2.Server{
		MaxConcurrentStreams: 250,
		MaxReadFrameSize:     1 << 20, // 1MB
		IdleTimeout:          idleTimeout,
	}

	srv := &http.Server{
		Addr:              address,
		Handler:           conncause.RequestHandler(handler),
		IdleTimeout:       idleTimeout,
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
		ConnContext:       conncause.ConnContext,
	}

	if err := http2.ConfigureServer(srv, h2Server); err != nil {
		level.Error(f.logger).Log(
			definitions.LogKeyMsg, "Failed to configure HTTP/2 server",
			definitions.LogKeyError, err,
		)
	}

	return srv
}

// HAProxyListenerProvider binds listener sockets and wraps them for PROXY v2 when enabled.
type HAProxyListenerProvider struct {
	cfg    config.File
	logger *slog.Logger
	env    config.Environment
	redis  rediscli.Client
}

// NewHAProxyListenerProvider provides the exported NewHAProxyListenerProvider function.
func NewHAProxyListenerProvider(deps HTTPDeps) HAProxyListenerProvider {
	return HAProxyListenerProvider{cfg: deps.Cfg, logger: deps.Logger, env: deps.Env, redis: deps.Redis}
}

// Listen binds the TCP socket of one listener synchronously. With PROXY protocol enabled the socket is wrapped so
// every connection must carry a PROXY v2 header. Bind errors are returned instead of terminating the process.
func (p HAProxyListenerProvider) Listen(listener *config.HTTPListener) (net.Listener, error) {
	stream, err := net.Listen("tcp", listener.Address())
	if err != nil {
		return nil, fmt.Errorf("bind HTTP listener %s on %s: %w", listener.Name(), listener.Address(), err)
	}

	if !p.cfg.GetServer().IsHAproxyProtocolEnabled() {
		return stream, nil
	}

	return &proxyproto.Listener{
		Listener: stream,
		ConnPolicy: func(_ proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			return proxyproto.REQUIRE, nil
		},
	}, nil
}

// DefaultTLSConfigurator constructs tls.Config according to settings.
type DefaultTLSConfigurator struct {
	cfg            config.File
	logger         *slog.Logger
	env            config.Environment
	redis          rediscli.Client
	routeArtifacts *RouteArtifacts
}

// NewDefaultTLSConfigurator provides the exported NewDefaultTLSConfigurator function.
func NewDefaultTLSConfigurator(deps HTTPDeps) DefaultTLSConfigurator {
	return DefaultTLSConfigurator{
		cfg: deps.Cfg, logger: deps.Logger, env: deps.Env, redis: deps.Redis,
		routeArtifacts: deps.RouteArtifacts,
	}
}

// Build assembles the *tls.Config* of one listener honoring its CA, cipher suites, minimum TLS version,
// NextProtos and InsecureSkipVerify. If a CA is set, it is used for both RootCAs and optional client verification
// (VerifyClientCertIfGiven). It returns nil for listeners without TLS.
func (c DefaultTLSConfigurator) Build(listener *config.HTTPListener) (*tls.Config, error) {
	settings := listener.TLS()
	if !settings.IsEnabled() {
		return nil, nil
	}

	if c.routeArtifacts == nil {
		return nil, fmt.Errorf("prepared HTTP TLS route artifacts are unavailable")
	}

	certificate, err := c.routeArtifacts.HTTPServerCertificateFor(listener.Name())
	if err != nil {
		return nil, err
	}

	caCertPool := c.routeArtifacts.HTTPClientCAsFor(listener.Name())
	tlsConfig := &tls.Config{
		Certificates:       []tls.Certificate{certificate},
		NextProtos:         []string{"h3", "h2", "http/1.1"},
		MinVersion:         config.TLSMinVersionValue(settings.GetMinTLSVersion()),
		RootCAs:            caCertPool,
		CipherSuites:       c.cipherSuites(settings.GetCipherSuites()),
		InsecureSkipVerify: settings.GetSkipVerify(),
	}

	if caCertPool != nil {
		tlsConfig.ClientCAs = caCertPool
		tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
	}

	return tlsConfig, nil
}

// cipherSuites maps the configured cipher names and warns about unknown ones.
func (c DefaultTLSConfigurator) cipherSuites(preferredCiphers []string) []uint16 {
	knownCipherSuites := config.TLSCipherSuiteValues(preferredCiphers)
	cipherSuites := make([]uint16, 0, len(knownCipherSuites))
	cipherSuites = append(cipherSuites, knownCipherSuites...)

	if len(knownCipherSuites) == len(preferredCiphers) {
		return cipherSuites
	}

	for _, cipherString := range preferredCiphers {
		if _, ok := config.TLSCipherSuiteValue(cipherString); !ok {
			_ = level.Warn(c.logger).Log(definitions.LogKeyMsg, fmt.Sprintf("Cipher suite %s not found", cipherString))
		}
	}

	return cipherSuites
}

// DefaultServerSignals provides default channels for HTTP and HTTP/3 lifecycle notifications.
type DefaultServerSignals struct {
	httpDone  chan Done
	http3Done chan Done
}

// NewDefaultServerSignals creates a ServerSignals implementation. If enableHTTP3
// is true, the HTTP/3 done channel will be created as well.
func NewDefaultServerSignals(enableHTTP3 bool) *DefaultServerSignals {
	// Buffered channels avoid shutdown goroutines blocking indefinitely if no receiver
	// is currently waiting for the signal (e.g. restart timeouts or reordered stop hooks).
	s := &DefaultServerSignals{httpDone: make(chan Done, 1)}

	if enableHTTP3 {
		s.http3Done = make(chan Done, 1)
	}

	return s
}

// HTTPDone returns the channel that signals completion of the HTTP/1.1+2
// server lifecycle (graceful shutdown of every listener finished).
func (s *DefaultServerSignals) HTTPDone() chan Done {
	return s.httpDone
}

// HTTP3Done returns the channel that signals completion of the HTTP/3 server
// lifecycle (every HTTP/3 server closed). It may be nil if HTTP/3 is disabled.
func (s *DefaultServerSignals) HTTP3Done() chan Done {
	return s.http3Done
}

// DefaultTransportRunner serves bound listeners with HTTP/1.1+2 and optional HTTP/3 and shuts them down gracefully.
type DefaultTransportRunner struct {
	cfg    config.File
	logger *slog.Logger
	env    config.Environment
	redis  rediscli.Client
}

// NewDefaultTransportRunner provides the exported NewDefaultTransportRunner function.
func NewDefaultTransportRunner(deps HTTPDeps) DefaultTransportRunner {
	return DefaultTransportRunner{cfg: deps.Cfg, logger: deps.Logger, env: deps.Env, redis: deps.Redis}
}

// Serve starts every bound listener and manages graceful shutdown on context cancellation. The done signals fire
// once, after every listener has stopped, so shutdown waiters stay independent of the listener count.
func (r DefaultTransportRunner) Serve(ctx context.Context, listeners []*BoundListener, signals ServerSignals) {
	var (
		httpServers sync.WaitGroup
		h3Servers   sync.WaitGroup
	)

	for _, bound := range listeners {
		httpServers.Go(func() { r.shutdownOnCancel(ctx, bound) })

		go r.serveStream(bound)

		if bound.h3 != nil {
			h3Servers.Go(func() { r.serveHTTP3(ctx, bound) })
		}
	}

	go func() {
		httpServers.Wait()
		notifyDone(signalChannel(signals, false))
	}()

	go func() {
		h3Servers.Wait()
		notifyDone(signalChannel(signals, true))
	}()
}

// shutdownOnCancel gracefully stops the HTTP/1.1+2 server of one listener once ctx is canceled.
func (r DefaultTransportRunner) shutdownOnCancel(ctx context.Context, bound *BoundListener) {
	<-ctx.Done()

	// Do not derive the shutdown context from ctx: ctx is already canceled here and would
	// make the shutdown deadline immediately expire, preventing the listener from closing.
	waitCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	_ = bound.server.Shutdown(waitCtx)
}

// serveStream runs HTTP/1.1+2 on the pre-bound stream socket of one listener.
func (r DefaultTransportRunner) serveStream(bound *BoundListener) {
	// The cause listener sits below TLS and above PROXY protocol, so it sees raw transport errors.
	stream := conncause.NewListener(bound.stream)

	var err error

	if bound.server.TLSConfig != nil {
		err = bound.server.ServeTLS(stream, "", "")
	} else {
		err = bound.server.Serve(stream)
	}

	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		logAndExit(r.logger, "HTTP/1.1 and HTTP/2 server error on listener "+bound.listener.Name(), err)
	}
}

// serveHTTP3 runs HTTP/3 on the pre-bound UDP socket of one listener until ctx is canceled.
func (r DefaultTransportRunner) serveHTTP3(ctx context.Context, bound *BoundListener) {
	go func() {
		<-ctx.Done()

		_ = bound.h3.Close()
	}()

	if err := bound.h3.Serve(bound.packet); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
		logAndExit(r.logger, "HTTP/3 server error on listener "+bound.listener.Name(), err)
	}
}

// signalChannel returns the HTTP or HTTP/3 done channel of signals, nil when absent.
func signalChannel(signals ServerSignals, http3 bool) chan Done {
	if signals == nil {
		return nil
	}

	if http3 {
		return signals.HTTP3Done()
	}

	return signals.HTTPDone()
}

// notifyDone sends one non-blocking completion signal.
func notifyDone(done chan Done) {
	if done == nil {
		return
	}

	select {
	case done <- Done{}:
	default:
	}
}

// DefaultHTTPApp orchestrates all components and preserves exact behavior.
type DefaultHTTPApp struct {
	cfg    config.File
	logger *slog.Logger
	env    config.Environment
	redis  rediscli.Client

	Bootstrap         Bootstrap
	RouterComposer    RouterComposer
	HTTPServerFactory HTTPServerFactory
	ProxyProvider     ProxyListenerProvider
	TLSConfigurator   TLSConfigurator
	TransportRunner   TransportRunner
}

// NewDefaultHTTPApp constructs the default HTTP application facade that wires
// together the default implementations for bootstrapping, router composition,
// server factory, listener binding, TLS configuration, and transport runner.
func NewDefaultHTTPApp(deps HTTPDeps) *DefaultHTTPApp {
	return &DefaultHTTPApp{
		cfg:    deps.Cfg,
		logger: deps.Logger,
		env:    deps.Env,
		redis:  deps.Redis,

		Bootstrap:         NewDefaultBootstrap(deps),
		RouterComposer:    NewDefaultRouterComposer(deps),
		HTTPServerFactory: NewDefaultHTTPServerFactory(deps),
		ProxyProvider:     NewHAProxyListenerProvider(deps),
		TLSConfigurator:   NewDefaultTLSConfigurator(deps),
		TransportRunner:   NewDefaultTransportRunner(deps),
	}
}

// Start bootstraps dependencies (WebAuthn, Gin logging), builds one handler per configured listener with the route
// groups of its roles, binds every listener socket synchronously and finally hands the bound listeners to the
// TransportRunner. A bind or setup error is returned before any listener serves, so the caller can fail startup
// before privileges are dropped.
func (a *DefaultHTTPApp) Start(ctx context.Context, routes RouteSetups, signals ServerSignals) error {
	// Keep auth protect middleware as before
	mdauth.SetProtectMiddleware(func(cfg config.File, logger *slog.Logger) gin.HandlerFunc {
		return ProtectEndpointMiddleware(cfg, logger)
	})

	if err := a.Bootstrap.InitWebAuthn(); err != nil {
		return fmt.Errorf("initialize WebAuthn: %w", err)
	}

	a.Bootstrap.InitGinLogging()
	logProxyHTTP3(a.cfg, a.logger)

	bound, err := a.bindListeners(routes)
	if err != nil {
		return err
	}

	a.TransportRunner.Serve(ctx, bound, signals)

	return nil
}

// Helper: customWriter logs Gin output using slog at configured level via the wrapper.
type customWriter struct {
	logger *slog.Logger
	lvl    slog.Level
}

// Write satisfies io.Writer and forwards Gin logs to the project's structured
// logger at the configured level.
func (w *customWriter) Write(data []byte) (int, error) {
	switch w.lvl {
	case slog.LevelDebug:
		_ = level.Debug(w.logger).Log(definitions.LogKeyMsg, string(data))
	case slog.LevelError:
		_ = level.Error(w.logger).Log(
			definitions.LogKeyMsg, "Gin error",
			definitions.LogKeyError, string(data),
		)
	default:
		_ = level.Info(w.logger).Log(definitions.LogKeyMsg, string(data))
	}

	return len(data), nil
}

// Helper: log and exit with code 1 (preserves legacy behavior)
func logAndExit(logger *slog.Logger, message string, err error) {
	level.Error(logger).Log(
		definitions.LogKeyMsg, message,
		definitions.LogKeyMsg, "Exiting",
		definitions.LogKeyError, err,
	)
	os.Exit(1)
}

// Helper: warn about PROXY protocol + HTTP/3 unsupported combination.
func logProxyHTTP3(cfg config.File, logger *slog.Logger) {
	if cfg.GetServer().IsHTTP3Enabled() && cfg.GetServer().IsHAproxyProtocolEnabled() && cfg.GetServer().AnyHTTPListenerTLSEnabled() {
		level.Warn(logger).Log(definitions.LogKeyMsg, "PROXY protocol not supported for HTTP/3")
	}
}
