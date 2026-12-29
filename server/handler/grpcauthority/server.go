// Copyright (C) 2026 Christian Rößner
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

package grpcauthority

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	stderrors "errors"
	"fmt"
	"log/slog"
	"net"
	"runtime/debug"
	"strings"
	"time"

	authv1 "github.com/croessner/nauthilus/v4/api/auth/v1"
	identityv1 "github.com/croessner/nauthilus/v4/api/identity/v1"
	policyv1 "github.com/croessner/nauthilus/v4/api/policy/v1"
	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/bruteforce/tolerate"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/conncause"
	"github.com/croessner/nauthilus/v4/server/core"
	coreauth "github.com/croessner/nauthilus/v4/server/core/auth"
	"github.com/croessner/nauthilus/v4/server/core/localization"
	"github.com/croessner/nauthilus/v4/server/definitions"
	servererrors "github.com/croessner/nauthilus/v4/server/errors"
	handlerdeps "github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/handler/policygrpc"
	"github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/log/level"
	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"
	mdlimit "github.com/croessner/nauthilus/v4/server/middleware/limit"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	policy "github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	decisionservice "github.com/croessner/nauthilus/v4/server/policy/decision/service"
	"github.com/croessner/nauthilus/v4/server/policy/transportsecurity"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/util"

	"github.com/golang-jwt/jwt/v5"
	"go.opentelemetry.io/otel"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	authorizationMetadataKey          = "authorization"
	authorizationSchemeBearer         = "bearer"
	authorizationSchemeBasic          = "basic"
	edgeClusterMetadataKey            = "x-nauthilus-edge-cluster"
	edgeInstanceMetadataKey           = "x-nauthilus-edge-instance"
	authorityServicePrincipalFallback = "grpc-authority-caller"
)

// ServerDeps contains the dependencies required by the gRPC authority server.
type ServerDeps struct {
	Cfg                  config.File
	Env                  config.Environment
	Logger               *slog.Logger
	Redis                rediscli.Client
	AccountCache         *accountcache.Manager
	Channel              backend.Channel
	AuthService          core.AuthApplicationService
	PolicyService        decisionservice.PreparedService
	IdentityService      AuthorityIdentityService
	BackendRefs          BackendRefStore
	PluginBackendFactory core.BackendManagerFactory
	LDAPQueue            core.LDAPRequestQueue
	LDAPAuthQueue        core.LDAPAuthRequestQueue
	Tolerate             tolerate.Tolerate
	MessageResolver      localization.MessageResolver
	OIDCValidator        oidcbearer.TokenValidator
	// ManagedClients lets the bearer validator accept the tokens of managed clients; nil where they are off.
	ManagedClients *managedclient.Service
	Listener       net.Listener
	RouteArtifacts *core.RouteArtifacts
	// RequestLimit is the concurrency budget shared with the HTTP API; nil leaves the authority unlimited.
	RequestLimit *mdlimit.Counter
}

type grpcAuthorityServerConfigProvider interface {
	GetRuntimeGRPCAuthServer() *config.RuntimeGRPCAuthServerSection
}

// StartServer starts the optional gRPC authority listener and returns a done
// channel that is closed after graceful shutdown completes. A nil done channel
// means the listener is disabled.
func StartServer(ctx context.Context, deps ServerDeps) (<-chan struct{}, error) {
	grpcAuthorityConfig := runtimeGRPCAuthorityServerConfig(deps.Cfg)
	if !grpcAuthorityConfig.IsEnabled() {
		return nil, nil
	}

	if err := validateServerConfig(deps.Cfg); err != nil {
		return nil, err
	}

	if ctx == nil {
		ctx = context.Background()
	}

	listener := deps.Listener
	if listener == nil {
		var err error

		listener, err = net.Listen("tcp", grpcAuthorityConfig.GetAddress())
		if err != nil {
			return nil, fmt.Errorf("listen on runtime.servers.grpc.authority.address %q: %w", grpcAuthorityConfig.GetAddress(), err)
		}
	}

	server, err := NewServer(deps)
	if err != nil {
		_ = listener.Close()

		return nil, err
	}

	done := make(chan struct{})
	go serveGRPCAuthority(ctx, deps.effectiveLogger(), server, listener, done)

	_ = level.Info(deps.effectiveLogger()).Log(
		definitions.LogKeyMsg, "Starting Nauthilus gRPC authority server",
		"address", grpcAuthorityConfig.GetAddress(),
		"tls", grpcAuthorityConfig.GetTLS().IsEnabled(),
		"max_connection_age", grpcAuthorityConfig.GetKeepAlive().GetMaxConnectionAge(),
		"max_connection_age_grace", grpcAuthorityConfig.GetKeepAlive().GetMaxConnectionAgeGrace(),
	)

	return done, nil
}

// NewServer builds a gRPC authority server and registers its services.
func NewServer(deps ServerDeps) (*grpc.Server, error) {
	if err := validateServerConfig(deps.Cfg); err != nil {
		return nil, err
	}

	if deps.AuthService == nil {
		return nil, fmt.Errorf("%w: gRPC auth application authority", core.ErrAuthApplicationDependencyMissing)
	}

	if deps.PolicyService == nil {
		return nil, fmt.Errorf("%w: gRPC Policy decision authority", decisionservice.ErrDecisionServiceDependencyMissing)
	}

	grpcAuthorityConfig := runtimeGRPCAuthorityServerConfig(deps.Cfg)
	options := []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(UnaryServerInterceptor(deps)),
	}
	options = append(options, newConnectionLifetimePolicy(grpcAuthorityConfig.GetKeepAlive()).serverOptions()...)

	if grpcAuthorityConfig.GetTLS().IsEnabled() {
		tlsConfig, err := buildServerTLSConfig(grpcAuthorityConfig.GetTLS(), deps.RouteArtifacts)
		if err != nil {
			return nil, err
		}

		options = append(options, grpc.Creds(credentials.NewTLS(tlsConfig)))
	}

	backendRefs, err := deps.backendRefStore(grpcAuthorityConfig.GetBackendRefs())
	if err != nil {
		return nil, err
	}

	authService := deps.AuthService

	var identityService AuthorityIdentityService

	if backendRefs != nil {
		identityService = deps.authorityIdentityService(authService)
	}

	server := grpc.NewServer(options...)
	handler := NewWithServices(
		authService,
		deps.MessageResolver,
		identityService,
		backendRefs,
	).withLogger(deps.effectiveLogger()).withResponseConfig(deps.Cfg)
	authv1.RegisterAuthServiceServer(server, handler)

	if backendRefs != nil {
		identityv1.RegisterIdentityBackendServiceServer(server, handler)
	}

	policyv1.RegisterPolicyDecisionServiceServer(server, policygrpc.New(deps.PolicyService, policyAuthenticationEvidence))

	return server, nil
}

// UnaryServerInterceptor returns the complete authority unary interceptor chain.
func UnaryServerInterceptor(deps ServerDeps) grpc.UnaryServerInterceptor {
	requestMetrics := newGRPCRequestMetrics(deps.Cfg, stats.GetMetrics())

	return unaryServerInterceptor(deps, requestMetrics.UnaryServerInterceptor())
}

// unaryServerInterceptor composes the authority response-boundary interceptor order.
func unaryServerInterceptor(deps ServerDeps, requestMetrics grpc.UnaryServerInterceptor) grpc.UnaryServerInterceptor {
	deps = deps.withSharedOIDCValidator()

	return chainUnaryInterceptors(
		requestContextInterceptor(),
		postActionResponseCompletionInterceptor(),
		requestMetrics,
		recoveryInterceptor(deps),
		requestLimitInterceptor(deps.RequestLimit),
		traceContextInterceptor(),
		loggingTracingInterceptor(deps),
		mtlsInterceptor(deps),
		backchannelAuthInterceptor(deps),
	)
}

// requestLimitInterceptor rejects calls with ResourceExhausted while the shared concurrency budget is exhausted.
// Without it the gRPC authority accepted any number of concurrent calls, and a saturated director drove the
// process out of memory although the HTTP API was limited. Rejections cost almost nothing, so callers fail fast
// and can retry instead of queueing inside the server.
func requestLimitInterceptor(limit *mdlimit.Counter) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if limit == nil {
			return handler(ctx, req)
		}

		if _, acquired := limit.TryAcquire(); !acquired {
			return nil, status.Error(codes.ResourceExhausted, "Too many concurrent requests")
		}
		defer limit.Release()

		return handler(ctx, req)
	}
}

// requestContextInterceptor anchors the call context as the request context, so failure logs below the transport
// can tell a canceled call from a call that received a cancellation from shared work.
func requestContextInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(conncause.WithRequestContext(ctx), req)
	}
}

// postActionResponseCompletionInterceptor opens the gate when the unary chain returns.
func postActionResponseCompletionInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		requestContext, gate := core.ContextWithPostActionExecutionGate(ctx)
		defer gate.Complete()

		return handler(requestContext, req)
	}
}

func serveGRPCAuthority(
	ctx context.Context,
	logger *slog.Logger,
	server *grpc.Server,
	listener net.Listener,
	done chan<- struct{},
) {
	defer close(done)

	go func() {
		<-ctx.Done()

		stopped := make(chan struct{})

		go func() {
			server.GracefulStop()
			close(stopped)
		}()

		select {
		case <-stopped:
		case <-time.After(30 * time.Second):
			server.Stop()
		}
	}()

	if err := server.Serve(listener); err != nil && !stderrors.Is(err, grpc.ErrServerStopped) {
		_ = level.Error(logger).Log(
			definitions.LogKeyMsg, "gRPC authority server failed",
			definitions.LogKeyError, err,
		)
	}
}

func validateServerConfig(cfg config.File) error {
	provider, ok := cfg.(config.RuntimeGRPCAuthServerProvider)
	if !ok {
		return nil
	}

	return config.ValidateGRPCAuthServerConfig(provider)
}

func runtimeGRPCAuthorityServerConfig(cfg config.File) *config.RuntimeGRPCAuthServerSection {
	provider, ok := cfg.(grpcAuthorityServerConfigProvider)
	if !ok {
		return &config.RuntimeGRPCAuthServerSection{}
	}

	return provider.GetRuntimeGRPCAuthServer()
}

// authorityIdentityService reuses the exact AuthService instance owned by the gRPC server.
func (d ServerDeps) authorityIdentityService(authService core.AuthApplicationService) AuthorityIdentityService {
	if d.IdentityService != nil {
		return d.IdentityService
	}

	return NewBackendManagerIdentityService(BackendManagerIdentityServiceDeps{
		AuthService: authService,
		AuthDeps: core.AuthDeps{
			Cfg:                  d.Cfg,
			Env:                  d.Env,
			Logger:               d.effectiveLogger(),
			Redis:                d.Redis,
			AccountCache:         d.AccountCache,
			Channel:              d.Channel,
			Tolerate:             d.Tolerate,
			PluginBackendFactory: d.PluginBackendFactory,
			HostServices:         coreauth.NewDefaultHostServices(),
			LDAPQueue:            d.LDAPQueue,
			LDAPAuthQueue:        d.LDAPAuthQueue,
		},
	})
}

// backendRefStore builds the explicitly enabled backend reference store.
func (d ServerDeps) backendRefStore(settings *config.RuntimeGRPCBackendRefsSection) (BackendRefStore, error) {
	if !settings.IsEnabled() {
		return nil, nil
	}

	if d.BackendRefs != nil {
		return d.BackendRefs, nil
	}

	if d.Redis == nil {
		return nil, stderrors.New("runtime.servers.grpc.authority.backend_refs.enabled requires Redis or an injected backend reference store")
	}

	authority := definitions.InstanceName
	if d.Cfg != nil {
		authority = d.Cfg.GetServer().GetInstanceName()
	}

	return NewRedisBackendRefStore(d.Redis, RedisBackendRefStoreOptions{Authority: authority}), nil
}

func (d ServerDeps) effectiveLogger() *slog.Logger {
	if d.Logger == nil {
		return slog.Default()
	}

	return d.Logger
}

// withSharedOIDCValidator resolves the bearer validator once per server, so its verification-key cache is
// reused across calls instead of being rebuilt with a new validator for every request.
func (d ServerDeps) withSharedOIDCValidator() ServerDeps {
	d.OIDCValidator = d.effectiveOIDCValidator()

	return d
}

func (d ServerDeps) effectiveOIDCValidator() oidcbearer.TokenValidator {
	if d.OIDCValidator != nil {
		return d.OIDCValidator
	}

	if d.Cfg == nil || d.Redis == nil {
		return nil
	}

	return idp.NewNauthilusIDP(handlerdeps.TokenValidation{
		Cfg:            d.Cfg,
		Env:            d.Env,
		Logger:         d.effectiveLogger(),
		Redis:          d.Redis,
		AccountCache:   d.AccountCache,
		Channel:        d.Channel,
		ManagedClients: d.ManagedClients,
	}.Deps())
}

// buildServerTLSConfig applies listener settings to the pre-parsed sealed identity and trust material.
func buildServerTLSConfig(tlsSection *config.RuntimeGRPCTLSSection, artifacts *core.RouteArtifacts) (*tls.Config, error) {
	if tlsSection == nil || !tlsSection.IsEnabled() {
		return nil, nil
	}

	if artifacts == nil {
		return nil, fmt.Errorf("prepared gRPC route artifacts are unavailable")
	}

	return artifacts.GRPCServerTLSConfig(tlsSection)
}

func chainUnaryInterceptors(interceptors ...grpc.UnaryServerInterceptor) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		chainedHandler := handler

		for i := len(interceptors) - 1; i >= 0; i-- {
			current := interceptors[i]
			next := chainedHandler
			chainedHandler = func(interceptor grpc.UnaryServerInterceptor, nextHandler grpc.UnaryHandler) grpc.UnaryHandler {
				return func(ctx context.Context, req any) (any, error) {
					return interceptor(ctx, req, info, nextHandler)
				}
			}(current, next)
		}

		return chainedHandler(ctx, req)
	}
}

func recoveryInterceptor(deps ServerDeps) grpc.UnaryServerInterceptor {
	logger := deps.effectiveLogger()

	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (response any, err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				_ = level.Error(logger).Log(
					definitions.LogKeyMsg, "Recovered panic in gRPC authority request",
					definitions.LogKeyError, fmt.Sprint(recovered),
					"method", grpcFullMethod(info),
					"stack", string(debug.Stack()),
				)

				response = nil
				err = status.Error(codes.Internal, "internal gRPC authority error")
			}
		}()

		return handler(ctx, req)
	}
}

func traceContextInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok || len(md) == 0 {
			return handler(ctx, req)
		}

		traceCtx := otel.GetTextMapPropagator().Extract(ctx, grpcMetadataCarrier(md))

		return handler(traceCtx, req)
	}
}

type grpcMetadataCarrier metadata.MD

func (c grpcMetadataCarrier) Get(key string) string {
	values := metadata.MD(c).Get(key)
	if len(values) == 0 {
		return ""
	}

	return values[0]
}

func (c grpcMetadataCarrier) Set(key string, value string) {
	metadata.MD(c).Set(strings.ToLower(key), value)
}

func (c grpcMetadataCarrier) Keys() []string {
	keys := make([]string, 0, len(c))
	for key := range c {
		keys = append(keys, key)
	}

	return keys
}

func loggingTracingInterceptor(deps ServerDeps) grpc.UnaryServerInterceptor {
	logger := deps.effectiveLogger()
	tracer := monittrace.New("nauthilus/grpc")

	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		method := grpcFullMethod(info)
		start := time.Now()

		traceCtx, span := tracer.StartServer(ctx, grpcSpanName(method))
		defer span.End()

		response, err := handler(traceCtx, req)
		code := status.Code(err)
		logFields := []any{
			definitions.LogKeyMsg, "gRPC authority request completed",
			"method", method,
			"status", code.String(),
			"duration", time.Since(start).String(),
		}
		logFields = append(logFields, grpcRequestLogFields(req)...)
		logFields = append(logFields, grpcResponseLogFields(response)...)

		util.DebugModuleWithCfg(traceCtx, deps.Cfg, logger, definitions.DbgAuth, logFields...)

		return response, err
	}
}

func grpcRequestLogFields(req any) []any {
	switch typed := req.(type) {
	case *authv1.AuthRequest:
		fields := grpcStructuredRequestLogFields(typed)

		return appendNonZeroUint32LogField(fields, definitions.LogKeyAuthLoginAttempt, typed.GetAuthLoginAttempt())
	case *authv1.LookupIdentityRequest:
		return grpcStructuredRequestLogFields(typed)
	case *authv1.ListAccountsRequest:
		return grpcCommonRequestLogFields(typed)
	default:
		return nil
	}
}

type grpcCommonRequestLogSource interface {
	GetUsername() string
	GetClientIp() string
	GetClientPort() string
	GetClientHostname() string
	GetClientId() string
	GetExternalSessionId() string
	GetUserAgent() string
	GetLocalIp() string
	GetLocalPort() string
	GetProtocol() string
	GetMethod() string
	GetOidcCid() string
}

type grpcStructuredRequestLogSource interface {
	grpcCommonRequestLogSource
	GetSsl() string
	GetSslSessionId() string
	GetSslClientVerify() string
	GetSslClientDn() string
	GetSslClientCn() string
	GetSslIssuer() string
	GetSslClientNotbefore() string
	GetSslClientNotafter() string
	GetSslSubjectDn() string
	GetSslIssuerDn() string
	GetSslClientSubjectDn() string
	GetSslClientIssuerDn() string
	GetSslProtocol() string
	GetSslCipher() string
	GetSslSerial() string
	GetSslFingerprint() string
}

func grpcCommonRequestLogFields(req grpcCommonRequestLogSource) []any {
	fields := make([]any, 0, 28)
	fields = appendNonEmptyLogField(fields, definitions.LogKeyUsername, req.GetUsername())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyClientIP, req.GetClientIp())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyClientPort, req.GetClientPort())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyClientHost, req.GetClientHostname())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyClientID, req.GetClientId())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyExternalSession, req.GetExternalSessionId())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyUserAgent, req.GetUserAgent())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyLocalIP, req.GetLocalIp())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyPort, req.GetLocalPort())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyProtocol, req.GetProtocol())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyAuthMethod, req.GetMethod())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyOIDCCID, req.GetOidcCid())

	return fields
}

func grpcStructuredRequestLogFields(req grpcStructuredRequestLogSource) []any {
	fields := grpcCommonRequestLogFields(req)
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSL, req.GetSsl())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLSessionID, req.GetSslSessionId())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLClientVerify, req.GetSslClientVerify())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLClientDN, req.GetSslClientDn())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLClientCN, req.GetSslClientCn())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLIssuer, req.GetSslIssuer())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLClientNotBefore, req.GetSslClientNotbefore())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLClientNotAfter, req.GetSslClientNotafter())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLSubjectDN, req.GetSslSubjectDn())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLIssuerDN, req.GetSslIssuerDn())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLClientSubjectDN, req.GetSslClientSubjectDn())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLClientIssuerDN, req.GetSslClientIssuerDn())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyTLSSecure, req.GetSslProtocol())
	fields = appendNonEmptyLogField(fields, definitions.LogKeyTLSCipher, req.GetSslCipher())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLSerial, req.GetSslSerial())
	fields = appendNonEmptyLogField(fields, definitions.LogKeySSLFingerprint, req.GetSslFingerprint())

	return fields
}

func grpcResponseLogFields(response any) []any {
	switch typed := response.(type) {
	case *authv1.AuthResponse:
		fields := make([]any, 0, 4)
		fields = appendNonEmptyLogField(fields, definitions.LogKeyGUID, typed.GetSession())
		fields = appendNonEmptyLogField(fields, "decision", typed.GetDecision().String())

		return fields
	case *authv1.ListAccountsResponse:
		return appendNonEmptyLogField(nil, definitions.LogKeyGUID, typed.GetSession())
	default:
		return nil
	}
}

func appendNonEmptyLogField(fields []any, key, value string) []any {
	if value == "" {
		return fields
	}

	return append(fields, key, value)
}

func appendNonZeroUint32LogField(fields []any, key string, value uint32) []any {
	if value == 0 {
		return fields
	}

	return append(fields, key, value)
}

func mtlsInterceptor(deps ServerDeps) grpc.UnaryServerInterceptor {
	tlsSection := runtimeGRPCAuthorityServerConfig(deps.Cfg).GetTLS()

	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if !tlsSection.RequiresClientCert() {
			return handler(ctx, req)
		}

		requestPeer, ok := peer.FromContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "missing gRPC peer information")
		}

		tlsInfo, ok := requestPeer.AuthInfo.(credentials.TLSInfo)
		if !ok || len(tlsInfo.State.PeerCertificates) == 0 {
			return nil, status.Error(codes.Unauthenticated, "client certificate is required")
		}

		return handler(ctx, req)
	}
}

func backchannelAuthInterceptor(deps ServerDeps) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		fullMethod := grpcFullMethod(info)
		if fullMethod == policyv1.PolicyDecisionService_Evaluate_FullMethodName {
			return handler(ctx, req)
		}

		if !knownAuthorityMethod(fullMethod) {
			return nil, status.Error(codes.Unimplemented, "unknown gRPC authority method")
		}

		authCtx := context.WithValue(ctx, authorityRequestContextKey{}, req)

		result, err := authenticateCaller(authCtx, deps, fullMethod)
		if err != nil {
			return nil, err
		}

		if result.claims != nil {
			ctx = core.ContextWithOIDCClaims(ctx, result.claims)
		}

		ctx = contextWithAuthorityCaller(ctx, result.caller)

		return handler(ctx, req)
	}
}

// policyAuthenticationEvidence extracts presentation and transport evidence without Policy validation.
func policyAuthenticationEvidence(ctx context.Context) (decision.AuthenticationInput, error) {
	kind, credential, err := policyAuthorizationCredential(authorizationMetadata(ctx))
	if err != nil {
		if status.Code(err) == codes.ResourceExhausted {
			return decision.AuthenticationInput{}, err
		}

		return decision.AuthenticationInput{}, status.Error(codes.Unauthenticated, "policy credentials required")
	}
	defer zeroBytes(credential)

	evidence := transportsecurity.NewGRPC(policyPeerAuthInfo(ctx), policyMTLSIdentity(ctx))
	mtlsIdentity, _ := evidence.MTLSIdentity()

	input, err := decision.NewAuthenticationInput(decision.AuthenticationEvidence{
		Kind:          kind,
		Credential:    credential,
		TransportKind: grpcTransportKind,
		Listener:      grpcAuthorityListener,
		GRPCMethod:    policyv1.PolicyDecisionService_Evaluate_FullMethodName,
		Peer:          callerPeerIP(ctx),
		MTLSIdentity:  mtlsIdentity,
		Protected:     evidence.Protected(),
	})
	if err != nil {
		return decision.AuthenticationInput{}, status.Error(codes.Unauthenticated, "policy credentials required")
	}

	return input, nil
}

// policyAuthorizationCredential accepts exactly one opaque Bearer or Policy-Basic metadata presentation.
func policyAuthorizationCredential(values []string) (string, []byte, error) {
	if len(values) != 1 {
		return "", nil, stderrors.New("one policy authorization value is required")
	}

	scheme, payload, ok := splitAuthorization(values[0])
	if !ok {
		return "", nil, stderrors.New("invalid policy authorization metadata")
	}

	switch scheme {
	case authorizationSchemeBearer:
		if len(payload) > decision.MaximumOpaqueCredentialBytes {
			return "", nil, status.Error(codes.ResourceExhausted, "Policy credentials exceed the message limit")
		}

		return policy.CallerAuthenticationKindBearer, []byte(payload), nil
	case authorizationSchemeBasic:
		if len(payload) > base64.StdEncoding.EncodedLen(decision.MaximumOpaqueCredentialBytes) {
			return "", nil, status.Error(codes.ResourceExhausted, "Policy credentials exceed the message limit")
		}

		decoded, err := base64.StdEncoding.DecodeString(payload)
		if err != nil || len(decoded) == 0 || len(decoded) > decision.MaximumOpaqueCredentialBytes {
			return "", nil, stderrors.New("invalid Policy-Basic presentation")
		}

		return policy.CallerAuthenticationKindBasic, decoded, nil
	default:
		return "", nil, stderrors.New("unsupported policy authorization metadata")
	}
}

// policyPeerAuthInfo returns only gRPC's concrete peer authentication evidence.
func policyPeerAuthInfo(ctx context.Context) credentials.AuthInfo {
	requestPeer, ok := peer.FromContext(ctx)
	if !ok || requestPeer == nil {
		return nil
	}

	return requestPeer.AuthInfo
}

// policyMTLSIdentity returns the leaf identity candidate for later verified-chain gating.
func policyMTLSIdentity(ctx context.Context) string {
	requestPeer, ok := peer.FromContext(ctx)
	if !ok || requestPeer == nil {
		return ""
	}

	switch tlsInfo := requestPeer.AuthInfo.(type) {
	case credentials.TLSInfo:
		return peerCertificateCommonName(tlsInfo.State.PeerCertificates)
	case *credentials.TLSInfo:
		if tlsInfo == nil {
			return ""
		}

		return peerCertificateCommonName(tlsInfo.State.PeerCertificates)
	default:
		return ""
	}
}

// peerCertificateCommonName returns the leaf common name without claiming chain verification.
func peerCertificateCommonName(certificates []*x509.Certificate) string {
	return transportsecurity.LeafCommonName(certificates)
}

// knownAuthorityMethod identifies only methods deliberately handled by this listener.
func knownAuthorityMethod(fullMethod string) bool {
	if _, ok := staticScopeRequirements[fullMethod]; ok {
		return true
	}

	return fullMethod == identityv1.IdentityBackendService_ResolveUser_FullMethodName ||
		fullMethod == identityv1.IdentityBackendService_GetMFAState_FullMethodName
}

type callerAuthResult struct {
	claims jwt.MapClaims
	caller authorityCaller
}

type authorityCaller struct {
	Principal          string
	MTLSClientIdentity string
	EdgeClusterID      string
	EdgeInstanceID     string
	AllScopes          bool
}

type authorityCallerContextKey struct{}

type authorityRequestContextKey struct{}

func contextWithAuthorityCaller(ctx context.Context, caller authorityCaller) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}

	if caller.Principal == "" {
		caller.Principal = authorityServicePrincipalFallback
	}

	return context.WithValue(ctx, authorityCallerContextKey{}, caller)
}

func authorityCallerFromContext(ctx context.Context) authorityCaller {
	if ctx == nil {
		return authorityCaller{Principal: authorityServicePrincipalFallback}
	}

	caller, ok := ctx.Value(authorityCallerContextKey{}).(authorityCaller)
	if !ok {
		return authorityCaller{Principal: authorityServicePrincipalFallback}
	}

	if caller.Principal == "" {
		caller.Principal = authorityServicePrincipalFallback
	}

	return caller
}

func authorityCallerFromContextValues(ctx context.Context, principal string, allScopes bool) authorityCaller {
	return authorityCaller{
		Principal:      strings.TrimSpace(principal),
		EdgeClusterID:  firstIncomingMetadata(ctx, edgeClusterMetadataKey),
		EdgeInstanceID: firstIncomingMetadata(ctx, edgeInstanceMetadataKey),
		AllScopes:      allScopes,
	}
}

func authorityCallerFromClaims(ctx context.Context, claims jwt.MapClaims) authorityCaller {
	principal := claimString(claims, "sub")
	if principal == "" {
		principal = claimString(claims, "client_id")
	}

	if principal == "" {
		principal = claimString(claims, "azp")
	}

	if principal == "" {
		principal = claimString(claims, "iss")
	}

	return authorityCallerFromContextValues(ctx, principal, false)
}

func claimString(claims jwt.MapClaims, key string) string {
	value, ok := claims[key]
	if !ok {
		return ""
	}

	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case fmt.Stringer:
		return strings.TrimSpace(typed.String())
	default:
		return strings.TrimSpace(fmt.Sprint(typed))
	}
}

func firstIncomingMetadata(ctx context.Context, key string) string {
	values := metadata.ValueFromIncomingContext(ctx, key)
	if len(values) == 0 {
		return ""
	}

	return strings.TrimSpace(values[0])
}

// authenticateCaller authenticates one authority RPC and records the outcome in the caller accounting.
// Callers are never blocked; a genuine rejection is only delayed.
func authenticateCaller(ctx context.Context, deps ServerDeps, fullMethod string) (callerAuthResult, error) {
	cfg := deps.Cfg
	if cfg == nil || cfg.GetServer() == nil {
		return callerAuthResult{}, status.Error(codes.Unauthenticated, "backchannel authentication is not configured")
	}

	basicEnabled := cfg.GetServer().GetBasicAuth().IsEnabled()

	oidcEnabled := cfg.GetServer().GetOIDCAuth().IsEnabled()
	if !basicEnabled && !oidcEnabled {
		return callerAuthResult{}, status.Error(codes.Unauthenticated, "backchannel authentication is not configured")
	}

	accounting := mdauth.NewCallerAccounting(deps.effectiveLogger(), mdauth.CallerTransportGRPC, callerPeerIP(ctx))

	// A request that already ended must not reach the token store.
	if ctx.Err() != nil {
		accounting.Unavailable()

		return callerAuthResult{}, endedRequestStatus(ctx)
	}

	result, err := authenticateCallerCredentials(ctx, deps, fullMethod, basicEnabled, oidcEnabled)

	recordCallerAuthOutcome(accounting, err)

	return result, err
}

// authenticateCallerCredentials checks the presented Basic or Bearer credentials without any accounting.
func authenticateCallerCredentials(
	ctx context.Context,
	deps ServerDeps,
	fullMethod string,
	basicEnabled bool,
	oidcEnabled bool,
) (callerAuthResult, error) {
	values := authorizationMetadata(ctx)
	if len(values) == 0 {
		return callerAuthFailure("missing authorization metadata")
	}

	if result, ok, err := authenticateBasicCaller(ctx, deps.Cfg, fullMethod, values, basicEnabled); ok {
		return result, err
	}

	if !oidcEnabled {
		return callerAuthFailure("invalid backchannel authorization metadata")
	}

	if result, ok, err := authenticateBearerCaller(ctx, deps, fullMethod, values); ok {
		return result, err
	}

	return callerAuthFailure("invalid backchannel authorization metadata")
}

// recordCallerAuthOutcome maps the RPC status to the caller accounting. Only Unauthenticated is a genuine
// credential rejection that is logged and delayed; a missing scope is denied without delay, and every
// other status is treated as undecided.
func recordCallerAuthOutcome(accounting *mdauth.CallerAccounting, err error) {
	switch code := status.Code(err); code {
	case codes.OK:
		accounting.Accept()
	case codes.Unauthenticated:
		accounting.Reject(status.Convert(err).Message())
	case codes.PermissionDenied:
		accounting.Deny()
	default:
		accounting.Unavailable()
	}
}

// authenticateBasicCaller authenticates the first valid Basic authorization value. A scoped credential needs
// the scopes of the RPC like a Bearer token; a missing scope ends the check with that status.
func authenticateBasicCaller(
	ctx context.Context,
	cfg config.File,
	fullMethod string,
	values []string,
	basicEnabled bool,
) (callerAuthResult, bool, error) {
	if !basicEnabled {
		return callerAuthResult{}, false, nil
	}

	for _, value := range values {
		scheme, payload, ok := splitAuthorization(value)
		if !ok || scheme != authorizationSchemeBasic {
			continue
		}

		caller := basicAuthorizationCaller(cfg, payload)
		if caller == nil {
			continue
		}

		if err := requireRPCScopes(ctx, fullMethod, caller); err != nil {
			return callerAuthResult{}, true, err
		}

		return callerAuthResult{
			caller: authorityCallerFromContextValues(ctx, caller.Identity(), caller.Unrestricted()),
		}, true, nil
	}

	return callerAuthResult{}, false, nil
}

// requireRPCScopes requires every scope of the RPC of an authenticated caller. The unrestricted Basic
// credential holds all of them.
func requireRPCScopes(ctx context.Context, fullMethod string, caller *mdauth.Caller) error {
	if caller.Unrestricted() {
		return nil
	}

	for _, requiredScope := range requiredScopesForRPC(fullMethod, requestFromContext(ctx)) {
		if !caller.HasScope(requiredScope) {
			return status.Error(codes.PermissionDenied, "missing required scope: "+requiredScope)
		}
	}

	return nil
}

// authenticateBearerCaller authenticates Bearer authorization values. A missing scope or a validation
// that could not be decided ends the check with that status instead of a credential rejection.
func authenticateBearerCaller(ctx context.Context, deps ServerDeps, fullMethod string, values []string) (callerAuthResult, bool, error) {
	var permissionErr, undecidedErr error

	for _, value := range values {
		scheme, payload, ok := splitAuthorization(value)
		if !ok || scheme != authorizationSchemeBearer {
			continue
		}

		claims, err := validateBearerAuthorization(ctx, deps, payload, fullMethod)
		if err == nil {
			return callerAuthResult{
				claims: claims,
				caller: authorityCallerFromClaims(ctx, claims),
			}, true, nil
		}

		switch status.Code(err) {
		case codes.PermissionDenied:
			permissionErr = err
		case codes.Unavailable, codes.Canceled, codes.DeadlineExceeded:
			if undecidedErr == nil {
				undecidedErr = err
			}
		}
	}

	if permissionErr != nil {
		return callerAuthResult{}, true, permissionErr
	}

	if undecidedErr != nil {
		return callerAuthResult{}, true, undecidedErr
	}

	return callerAuthResult{}, false, nil
}

// callerAuthFailure builds the uniform rejection for credentials that were checked and refused.
func callerAuthFailure(message string) (callerAuthResult, error) {
	return callerAuthResult{}, status.Error(codes.Unauthenticated, message)
}

func callerPeerIP(ctx context.Context) string {
	requestPeer, ok := peer.FromContext(ctx)
	if !ok || requestPeer.Addr == nil {
		return ""
	}

	if tcpAddr, ok := requestPeer.Addr.(*net.TCPAddr); ok && tcpAddr.IP != nil {
		return tcpAddr.IP.String()
	}

	host, _, err := net.SplitHostPort(requestPeer.Addr.String())
	if err == nil {
		return host
	}

	return requestPeer.Addr.String()
}

func authorizationMetadata(ctx context.Context) []string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil
	}

	return md.Get(authorizationMetadataKey)
}

func splitAuthorization(value string) (string, string, bool) {
	scheme, payload, ok := strings.Cut(strings.TrimSpace(value), " ")
	if !ok || strings.TrimSpace(payload) == "" {
		return "", "", false
	}

	return strings.ToLower(scheme), strings.TrimSpace(payload), true
}

// basicAuthorizationCaller resolves a Basic authorization payload to the configured backchannel caller.
func basicAuthorizationCaller(cfg config.File, payload string) *mdauth.Caller {
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return nil
	}
	defer zeroBytes(decoded)

	username, password, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return nil
	}

	return mdauth.AuthenticateBasicCaller(cfg, username, password)
}

func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

func validateBearerAuthorization(
	ctx context.Context,
	deps ServerDeps,
	token string,
	fullMethod string,
) (jwt.MapClaims, error) {
	validator := deps.effectiveOIDCValidator()
	if validator == nil {
		// A missing validator is a wiring fault of this instance, never a statement about the caller.
		return nil, status.Error(codes.Unavailable, "OIDC bearer validator is not configured")
	}

	claims, err := validator.ValidateToken(ctx, token)
	if err != nil {
		if servererrors.IsTokenValidationUnavailable(err) {
			return nil, undecidedValidationStatus(ctx)
		}

		return nil, status.Error(codes.Unauthenticated, "invalid bearer token")
	}

	if !oidcbearer.IsBackchannelAccessToken(claims) {
		return nil, status.Error(codes.Unauthenticated, "invalid bearer token")
	}

	if err := requireRPCScopes(ctx, fullMethod, oidcbearer.CallerFromClaims(claims)); err != nil {
		return nil, err
	}

	return claims, nil
}

// undecidedValidationStatus answers a token validation that could not reach a verdict. A request whose
// own context ended reports that; otherwise the token store is unavailable and the caller may retry.
// None of these codes may be read as rejected credentials.
func undecidedValidationStatus(ctx context.Context) error {
	if ctx.Err() != nil {
		return endedRequestStatus(ctx)
	}

	return status.Error(codes.Unavailable, "backchannel authentication is temporarily unavailable")
}

// endedRequestStatus reports a request whose own context was canceled or ran past its deadline.
func endedRequestStatus(ctx context.Context) error {
	if stderrors.Is(ctx.Err(), context.DeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, "backchannel authentication deadline exceeded")
	}

	return status.Error(codes.Canceled, "backchannel authentication canceled")
}

func requiredScopesForRPC(fullMethod string, request any) []string {
	if scopes, ok := staticScopeRequirements[fullMethod]; ok {
		return scopes
	}

	switch fullMethod {
	case identityv1.IdentityBackendService_ResolveUser_FullMethodName:
		return resolveUserRequiredScopes(request)
	case identityv1.IdentityBackendService_GetMFAState_FullMethodName:
		return getMFAStateRequiredScopes(request)
	default:
		return nil
	}
}

var staticScopeRequirements = map[string][]string{
	authv1.AuthService_Authenticate_FullMethodName:                            definitionsScopes(definitions.ScopeAuthenticate),
	authv1.AuthService_LookupIdentity_FullMethodName:                          definitionsScopes(definitions.ScopeLookupIdentity),
	authv1.AuthService_ListAccounts_FullMethodName:                            definitionsScopes(definitions.ScopeListAccounts),
	identityv1.IdentityBackendService_BeginTOTPRegistration_FullMethodName:    definitionsScopes(definitions.ScopeMFAWrite),
	identityv1.IdentityBackendService_FinishTOTPRegistration_FullMethodName:   definitionsScopes(definitions.ScopeMFAWrite),
	identityv1.IdentityBackendService_DeleteTOTP_FullMethodName:               definitionsScopes(definitions.ScopeMFAWrite),
	identityv1.IdentityBackendService_GenerateRecoveryCodes_FullMethodName:    definitionsScopes(definitions.ScopeMFAWrite),
	identityv1.IdentityBackendService_DeleteRecoveryCodes_FullMethodName:      definitionsScopes(definitions.ScopeMFAWrite),
	identityv1.IdentityBackendService_VerifyTOTP_FullMethodName:               definitionsScopes(definitions.ScopeMFAVerify),
	identityv1.IdentityBackendService_UseRecoveryCode_FullMethodName:          definitionsScopes(definitions.ScopeMFAVerify, definitions.ScopeMFAWrite),
	identityv1.IdentityBackendService_GetWebAuthnCredentials_FullMethodName:   definitionsScopes(definitions.ScopeWebAuthnRead),
	identityv1.IdentityBackendService_SaveWebAuthnCredential_FullMethodName:   definitionsScopes(definitions.ScopeWebAuthnWrite),
	identityv1.IdentityBackendService_UpdateWebAuthnCredential_FullMethodName: definitionsScopes(definitions.ScopeWebAuthnWrite),
	identityv1.IdentityBackendService_DeleteWebAuthnCredential_FullMethodName: definitionsScopes(definitions.ScopeWebAuthnWrite),
	identityv1.IdentityBackendService_ListAppPasswords_FullMethodName:         definitionsScopes(definitions.ScopeAppPasswordRead),
	identityv1.IdentityBackendService_AddAppPassword_FullMethodName:           definitionsScopes(definitions.ScopeAppPasswordWrite),
	identityv1.IdentityBackendService_DeleteAppPasswords_FullMethodName:       definitionsScopes(definitions.ScopeAppPasswordWrite),
}

func definitionsScopes(scopes ...string) []string {
	return scopes
}

func resolveUserRequiredScopes(request any) []string {
	scopes := []string{definitions.ScopeLookupIdentity}
	if resolveRequestNeedsAttributeRead(request) {
		scopes = append(scopes, definitions.ScopeAttributeRead)
	}

	if resolveRequest, ok := request.(resolveUserScopeRequest); ok {
		if resolveRequest.GetIncludeMfaState() {
			scopes = append(scopes, definitions.ScopeMFARead)
		}

		if resolveRequest.GetIncludeWebauthnCredentials() {
			scopes = append(scopes, definitions.ScopeWebAuthnRead)
		}
	}

	return scopes
}

func getMFAStateRequiredScopes(request any) []string {
	scopes := []string{definitions.ScopeMFARead}
	if mfaRequest, ok := request.(getMFAStateScopeRequest); ok && mfaRequest.GetIncludeWebauthnCredentials() {
		scopes = append(scopes, definitions.ScopeWebAuthnRead)
	}

	return scopes
}

type resolveUserScopeRequest interface {
	GetAttributes() *identityv1.AttributeRequest
	GetIncludeMfaState() bool
	GetIncludeWebauthnCredentials() bool
}

type getMFAStateScopeRequest interface {
	GetIncludeWebauthnCredentials() bool
}

func requestFromContext(ctx context.Context) any {
	value := ctx.Value(authorityRequestContextKey{})
	if value == nil {
		return nil
	}

	return value
}

func resolveRequestNeedsAttributeRead(request any) bool {
	resolveRequest, ok := request.(resolveUserScopeRequest)
	if !ok || resolveRequest.GetAttributes() == nil {
		return false
	}

	attributes := resolveRequest.GetAttributes()

	return len(attributes.GetNames()) > 0 ||
		attributes.GetIncludeStandardIdentity() ||
		attributes.GetIncludeGroups() ||
		attributes.GetIncludeGroupDns() ||
		attributes.GetReportMissing()
}

// grpcSpanName maps gRPC methods to bounded observability labels.
func grpcSpanName(fullMethod string) string {
	switch fullMethod {
	case authv1.AuthService_Authenticate_FullMethodName:
		return "grpc.authority_authenticate"
	case authv1.AuthService_LookupIdentity_FullMethodName:
		return "grpc.authority_lookup_identity"
	case authv1.AuthService_ListAccounts_FullMethodName:
		return "grpc.authority_list_accounts"
	case policyv1.PolicyDecisionService_Evaluate_FullMethodName:
		return "grpc.policy_evaluate"
	}

	identityMethodPrefix := "/" + identityv1.IdentityBackendService_ServiceDesc.ServiceName + "/"
	if strings.HasPrefix(fullMethod, identityMethodPrefix) {
		return "grpc.authority_identity_backend"
	}

	return "grpc.authority_unknown"
}

func grpcFullMethod(info *grpc.UnaryServerInfo) string {
	if info == nil {
		return ""
	}

	return info.FullMethod
}
