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
	"net"
	"net/http"

	"github.com/croessner/nauthilus/v4/server/config"

	"github.com/gin-gonic/gin"
)

// HTTPApplication is a high-level façade to start the HTTP stack with injected route setup callbacks.
// It encapsulates bootstrapping, engine composition, server creation and transport serving.
type HTTPApplication interface {
	Start(ctx context.Context, routes RouteSetups, signals ServerSignals) error
}

// RouterComposer builds/configures the Gin engine and registers routes in the exact order as before.
type RouterComposer interface {
	// ForListener returns a composer whose engines serve only the route groups of listener.
	ForListener(listener *config.HTTPListener) RouterComposer
	ComposeEngine() *gin.Engine
	ApplyEarlyMiddlewares(*gin.Engine) // pprof, limit, logger
	ApplyCoreMiddlewares(*gin.Engine)  // recovery, proxies, compression, metrics
	RegisterRoutes(r *gin.Engine,
		setupHealth func(*gin.Engine),
		setupMetrics func(*gin.Engine),
		setupIDP func(*gin.Engine),
		setupBackchannel func(*gin.Engine),
	)
}

// HTTPServerFactory creates a configured http.Server for one listener address (incl. HTTP/2 settings).
type HTTPServerFactory interface {
	New(handler http.Handler, address string) *http.Server
}

// ProxyListenerProvider binds the stream socket of one listener, wrapped for PROXY v2 when enabled.
type ProxyListenerProvider interface {
	Listen(listener *config.HTTPListener) (net.Listener, error)
}

// TLSConfigurator encapsulates TLS parameters (CA, suites, min version, NextProtos...).
type TLSConfigurator interface {
	Build(listener *config.HTTPListener) (*tls.Config, error) // nil if TLS disabled
}

// ServerSignals encapsulates server lifecycle signaling channels used to
// coordinate graceful shutdown. Implementations may return nil for HTTP/3 when
// HTTP/3 is disabled. Each channel is signaled once after every listener stopped.
type ServerSignals interface {
	// HTTPDone returns a channel that is signaled when the HTTP/1.1+2
	// servers have terminated gracefully.
	HTTPDone() chan Done
	// HTTP3Done returns a channel that is signaled when the HTTP/3 servers
	// have terminated gracefully. It may be nil if HTTP/3 is disabled.
	HTTP3Done() chan Done
}

// TransportRunner serves bound listeners with HTTP/1.1+2 and optionally HTTP/3, and manages graceful shutdown and
// error handling. Cancellation of ctx triggers graceful shutdown of every listener.
type TransportRunner interface {
	Serve(ctx context.Context, listeners []*BoundListener, signals ServerSignals)
}

// Bootstrap initializes cross-cutting HTTP dependencies such as WebAuthn
// and Gin logging, before the router is built.
type Bootstrap interface {
	// InitWebAuthn initializes the global WebAuthn configuration from environment/config.
	// Returns an error if the configuration is invalid.
	InitWebAuthn() error
	// InitGinLogging wires Gin log writers and sets Gin mode based on configuration.
	InitGinLogging()
}
