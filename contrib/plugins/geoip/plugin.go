// Copyright (C) 2026 Christian Roessner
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

package main

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"sync"
	"time"

	"github.com/croessner/nauthilus/v4/contrib/plugins/internal/telemetry"
	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
)

const (
	pluginName           = "geoip"
	pluginVersion        = "0.1.0"
	componentASNLookup   = "asn_lookup"
	componentDatabase    = "database"
	componentSource      = "environment"
	metricLookupTotal    = "geoip_lookup_total"
	metricLookupTime     = "geoip_lookup_seconds"
	metricRecords        = "geoip_database_records"
	metricPrivacyRefresh = "geoip_privacy_source_refresh_total"
	metricPrivacyEntries = "geoip_privacy_snapshot_entries"
	metricLabelResult    = "result"
	metricLabelSource    = "source"
	metricLabelState     = "state"
	metricStateLoaded    = "loaded"
	resultError          = "error"
	resultInvalidIP      = "invalid_ip"
	resultMatched        = "matched"
	resultMiss           = "miss"
	logFieldLoadedAt     = "loaded_at"
	traceAttrComponent   = "plugin.component"
	traceAttrModule      = "plugin.module"
)

var _ pluginapi.Plugin = (*Plugin)(nil)
var _ pluginapi.RuntimePlugin = (*Plugin)(nil)
var _ pluginapi.ReloadablePlugin = (*Plugin)(nil)
var _ pluginapi.ReconfigureValidator = (*Plugin)(nil)

// NauthilusPlugin is the factory symbol loaded by the Nauthilus native plugin loader.
func NauthilusPlugin() (pluginapi.Plugin, error) {
	return NewPlugin(), nil
}

// Plugin coordinates lifecycle, state, and generic Decision Fact registration.
type Plugin struct {
	databaseOwner    *geoDatabaseOwner
	host             pluginapi.Host
	logger           pluginapi.Logger
	tracer           pluginapi.Tracer
	asnRegistry      *asnRegistrySnapshot
	asnLookup        *asnLookupService
	privacy          *privacyEngine
	databaseLoad     databaseLoader
	asnFetch         asnRegistryFetcher
	asnRouteFetch    asnRouteFetcher
	freshnessCounter *telemetry.Counter
	lookupCounter    pluginapi.Counter
	lookupLatency    pluginapi.Histogram
	recordGauge      pluginapi.Gauge
	privacyRefresh   pluginapi.Counter
	privacyEntries   pluginapi.Gauge
	refreshCancel    context.CancelFunc
	asnCancel        context.CancelFunc
	asnRouteCancel   context.CancelFunc
	privacyCancel    []context.CancelFunc
	config           moduleConfig
	configGeneration uint64
	mu               sync.RWMutex
}

// NewPlugin creates a GeoIP reference plugin instance.
func NewPlugin() *Plugin {
	return &Plugin{
		databaseOwner: newGeoDatabaseOwner(geoDatabases{}),
		databaseLoad:  loadConfiguredDatabase,
		asnFetch:      httpASNRegistryFetcher{},
		asnRouteFetch: httpASNRouteFetcher{},
	}
}

// Metadata returns the public plugin identity and API contract.
func (p *Plugin) Metadata() pluginapi.Metadata {
	return pluginapi.Metadata{
		Build:       pluginapi.BuildInfo{ArtifactIdentity: pluginapi.NativeArtifactIdentity()},
		Name:        pluginName,
		Version:     pluginVersion,
		APIVersion:  pluginapi.APIVersion,
		Description: "Reference GeoIP and ASN environment enrichment plugin.",
		DocsURL:     "server/docs/examples/go_plugin_geoip.yml",
		Features: []pluginapi.Feature{
			"asn_routing_snapshot",
			"asn_registry_refresh",
			"asn_mmdb",
			"decision_fact_provider",
			"init_task",
			"maxmind_mmdb",
			"reconfigure",
		},
	}
}

// Register freezes explicit generic lookup bindings and declares the database lifecycle task.
func (p *Plugin) Register(registrar pluginapi.Registrar) error {
	if registrar == nil {
		return fmt.Errorf("registrar is nil")
	}

	config, err := decodeModuleConfig(registrar.Config())
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.config = config
	p.mu.Unlock()

	decisionRegistrar, ok := registrar.(pluginapi.DecisionRegistrar)
	if !ok {
		return fmt.Errorf("registrar does not support the required generic decision fact provider")
	}

	for _, binding := range config.DecisionBindings {
		if err := decisionRegistrar.RegisterDecisionFactProvider(geoIPDecisionFactProvider{plugin: p, binding: binding}); err != nil {
			return err
		}
	}

	if err := registrar.RegisterInitTask(geoIPInitTask{plugin: p}); err != nil {
		return err
	}

	return nil
}

// Start captures host facades and registers bounded plugin-owned metrics.
func (p *Plugin) Start(ctx context.Context, host pluginapi.Host) error {
	if host == nil {
		return fmt.Errorf("plugin host is nil")
	}

	logger := host.Logger(pluginName)
	tracer := host.Tracer(pluginName)
	metrics := host.Metrics(pluginName)

	lookupCounter, lookupLatency, recordGauge, err := registerMetrics(metrics)
	if err != nil {
		return err
	}

	freshnessCounter, err := registerFreshnessMetric(metrics)
	if err != nil {
		return err
	}

	privacyRefresh, privacyEntries, err := registerPrivacyMetrics(metrics)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.host = host
	p.logger = logger
	p.tracer = tracer
	p.lookupCounter = lookupCounter
	p.freshnessCounter = freshnessCounter
	p.lookupLatency = lookupLatency
	p.recordGauge = recordGauge
	p.privacyRefresh = privacyRefresh
	p.privacyEntries = privacyEntries
	p.mu.Unlock()

	logger.Info(ctx, "geoip plugin started")

	return nil
}

// Stop cancels refresh work and keeps no request-time resources alive.
func (p *Plugin) Stop(ctx context.Context) error {
	p.mu.Lock()
	p.stopWorkersLocked()
	// Invalidate refreshes that are still loading so they cannot publish after Stop.
	p.configGeneration++
	owner := p.databaseOwner
	p.databaseOwner = newGeoDatabaseOwner(geoDatabases{})
	logger := p.logger
	p.mu.Unlock()

	if err := owner.WaitRetired(ctx); err != nil {
		return err
	}

	if logger != nil {
		logger.Info(ctx, "geoip plugin stopped")
	}

	return nil
}

// Reconfigure validates and atomically swaps database-backed plugin state.
func (p *Plugin) Reconfigure(ctx context.Context, view pluginapi.ConfigView) error {
	config, databases, privacy, err := p.loadConfigAndDatabases(ctx, view)
	if err != nil {
		return err
	}

	p.swapState(ctx, config, databases, privacy, true)

	return nil
}

// ValidateReconfigure decodes a candidate config and rejects restart-bound changes without loading databases.
func (p *Plugin) ValidateReconfigure(_ context.Context, view pluginapi.ConfigView) error {
	_, err := p.decodeReconfigureConfig(view)

	return err
}

// decodeReconfigureConfig decodes a candidate config and keeps the registration-time decision bindings fixed.
func (p *Plugin) decodeReconfigureConfig(view pluginapi.ConfigView) (moduleConfig, error) {
	config, err := decodeModuleConfig(view)
	if err != nil {
		return moduleConfig{}, err
	}

	p.mu.RLock()
	bindingsUnchanged := reflect.DeepEqual(config.DecisionBindings, p.config.DecisionBindings)
	p.mu.RUnlock()

	if !bindingsUnchanged {
		return moduleConfig{}, fmt.Errorf("decision_bindings: %w", pluginapi.ErrRestartRequired)
	}

	return config, nil
}

// loadConfigAndDatabases validates config and loads the referenced databases.
func (p *Plugin) loadConfigAndDatabases(ctx context.Context, view pluginapi.ConfigView) (moduleConfig, geoDatabases, *privacyEngine, error) {
	config, err := p.decodeReconfigureConfig(view)
	if err != nil {
		return moduleConfig{}, geoDatabases{}, nil, err
	}

	databases, err := p.loadDatabases(ctx, config)
	if err != nil {
		return moduleConfig{}, geoDatabases{}, nil, err
	}

	p.mu.RLock()
	host := p.host
	currentPrivacy := p.privacy
	currentPrivacyConfig := p.config.Privacy
	p.mu.RUnlock()

	privacy := currentPrivacy
	if currentPrivacy == nil || !reflect.DeepEqual(currentPrivacyConfig, config.Privacy) {
		privacy, err = loadPrivacyEngine(ctx, config.Privacy, host)
		if err != nil {
			closeDatabases(databases)

			return moduleConfig{}, geoDatabases{}, nil, err
		}
	}

	return config, databases, privacy, nil
}

// swapState publishes validated GeoIP and privacy state as one lifecycle transition.
func (p *Plugin) swapState(ctx context.Context, config moduleConfig, databases geoDatabases, privacy *privacyEngine, restartRefresh bool) {
	p.mu.Lock()
	p.privacy = privacy
	privacyEntries := p.privacyEntries
	p.mu.Unlock()

	if privacyEntries != nil && privacy != nil {
		privacyEntries.Set(ctx, float64(privacy.Records()))
	}

	p.swapDatabases(ctx, config, databases, restartRefresh)
}

// swapDatabases publishes validated databases and optionally restarts refresh work.
//
// restartRefresh marks a config transition: it restarts the workers and invalidates refreshes
// that were loaded for the previous config.
func (p *Plugin) swapDatabases(ctx context.Context, config moduleConfig, databases geoDatabases, restartRefresh bool) {
	p.mu.Lock()
	published := p.publishDatabasesLocked(config, databases, restartRefresh)
	p.mu.Unlock()

	published.finish(ctx, databases)
}

// swapRefreshedDatabases publishes refreshed databases only while the config they were loaded for is current.
func (p *Plugin) swapRefreshedDatabases(ctx context.Context, generation uint64, config moduleConfig, databases geoDatabases) bool {
	p.mu.Lock()
	if p.configGeneration != generation {
		p.mu.Unlock()

		return false
	}

	published := p.publishDatabasesLocked(config, databases, false)
	p.mu.Unlock()

	published.finish(ctx, databases)

	return true
}

// publishDatabasesLocked installs databases and config while the caller holds the write lock.
func (p *Plugin) publishDatabasesLocked(config moduleConfig, databases geoDatabases, restartRefresh bool) publishedDatabases {
	oldOwner := p.databaseOwner

	p.config = config
	p.databaseOwner = newGeoDatabaseOwner(databases)

	if config.ASNLookup.Enabled {
		if p.asnLookup == nil || restartRefresh {
			p.asnLookup = newASNLookupService()
		}
	} else {
		p.asnLookup = nil
	}

	if !config.ASNRegistry.Enabled {
		p.asnRegistry = nil
	}

	if restartRefresh {
		p.configGeneration++
		p.startWorkersLocked()
	}

	return publishedDatabases{previous: oldOwner, recordGauge: p.recordGauge, logger: p.logger}
}

// publishedDatabases carries the follow-up work of one database publication outside the state lock.
type publishedDatabases struct {
	previous    *geoDatabaseOwner
	recordGauge pluginapi.Gauge
	logger      pluginapi.Logger
}

// finish retires the replaced databases and reports the published ones.
func (d publishedDatabases) finish(ctx context.Context, databases geoDatabases) {
	d.previous.Retire()

	if d.recordGauge != nil {
		d.recordGauge.Set(ctx, float64(databases.Records()), pluginapi.LabelValue{Name: metricLabelState, Value: metricStateLoaded})
	}

	if d.logger != nil {
		d.logger.Info(
			ctx,
			"geoip database loaded",
			pluginapi.LogField{Key: "records", Value: databases.PrimaryRecords()},
			pluginapi.LogField{Key: "asn_records", Value: databases.ASNRecords()},
		)
	}
}

// currentConfig returns the config snapshot and whether a database is loaded.
func (p *Plugin) currentConfig() (moduleConfig, bool) {
	config, _, ready := p.refreshTarget()

	return config, ready
}

// refreshTarget returns the config snapshot, its generation, and whether a database is loaded.
func (p *Plugin) refreshTarget() (moduleConfig, uint64, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.config, p.configGeneration, p.databaseOwner.Ready()
}

type geoLookupResources struct {
	lease       *geoDatabaseLease
	tracer      pluginapi.Tracer
	asnLookup   *asnLookupService
	asnRegistry *asnRegistrySnapshot
}

// acquireLookupResources snapshots request resources and leases replaceable databases.
func (p *Plugin) acquireLookupResources() (*geoLookupResources, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	lease, ready := p.databaseOwner.Acquire()
	if !ready {
		return nil, false
	}

	return &geoLookupResources{
		lease:       lease,
		tracer:      p.tracer,
		asnLookup:   p.asnLookup,
		asnRegistry: p.asnRegistry,
	}, true
}

// lookupRecord runs database and ASN lookups without retaining the plugin state lock.
func (p *Plugin) lookupRecord(ctx context.Context, addr netip.Addr) (geoRecord, bool, error) {
	resources, ready := p.acquireLookupResources()
	if !ready {
		return geoRecord{}, false, fmt.Errorf("geoip database is not loaded")
	}
	defer resources.lease.Release()

	return resources.lookupRecord(ctx, addr)
}

// lookupRecord executes the immutable database and ASN enrichment chain.
func (r *geoLookupResources) lookupRecord(ctx context.Context, addr netip.Addr) (geoRecord, bool, error) {
	databases := r.lease.databases

	record, matched, err := traceGeoIPLookup(ctx, r.tracer, spanGeoIPPrimaryDatabaseLookup, func(spanCtx context.Context) (geoRecord, bool, error) {
		return databases.primary.Lookup(spanCtx, addr)
	})

	record.observedAt = databases.primary.SnapshotTime()
	if err != nil || !matched {
		return record, matched, err
	}

	if err := r.enrichASNLookup(ctx, addr, &record); err != nil {
		return record, matched, err
	}

	if err := r.enrichASNDatabase(ctx, addr, &record); err != nil {
		return record, matched, err
	}

	r.enrichASNRegistry(ctx, &record)

	return record, matched, nil
}

// enrichASNLookup adds local routing snapshot data when configured.
func (r *geoLookupResources) enrichASNLookup(ctx context.Context, addr netip.Addr, record *geoRecord) error {
	if r.asnLookup == nil {
		return nil
	}

	asnRecord, matched, err := traceGeoIPLookup(ctx, r.tracer, spanGeoIPASNRoutingLookup, func(spanCtx context.Context) (geoRecord, bool, error) {
		return r.asnLookup.Lookup(spanCtx, addr)
	})
	if err != nil {
		return err
	}

	if matched {
		record.observedAt = oldestEvidenceTime(record.observedAt, asnRecord.observedAt)
		mergeASNLookupRecord(record, asnRecord)
	}

	return nil
}

// enrichASNDatabase adds secondary ASN database data when configured.
func (r *geoLookupResources) enrichASNDatabase(ctx context.Context, addr netip.Addr, record *geoRecord) error {
	database := r.lease.databases.asn
	if database == nil {
		return nil
	}

	asnRecord, matched, err := traceGeoIPLookup(ctx, r.tracer, spanGeoIPASNDatabaseLookup, func(spanCtx context.Context) (geoRecord, bool, error) {
		return database.Lookup(spanCtx, addr)
	})
	if err != nil {
		return err
	}

	if matched {
		record.observedAt = oldestEvidenceTime(record.observedAt, database.SnapshotTime())
		mergeASNDatabaseRecord(record, asnRecord)
	}

	return nil
}

// enrichASNRegistry adds delegated registry metadata for a resolved ASN.
func (r *geoLookupResources) enrichASNRegistry(ctx context.Context, record *geoRecord) {
	if record.ASN <= 0 || r.asnRegistry == nil {
		return
	}

	asnRecord, matched, _ := traceGeoIPLookup(ctx, r.tracer, spanGeoIPASNRegistryLookup, func(context.Context) (asnRegistryRecord, bool, error) {
		registryRecord, found := r.asnRegistry.Lookup(record.ASN)

		return registryRecord, found, nil
	})
	if !matched {
		return
	}

	record.observedAt = oldestEvidenceTime(record.observedAt, r.asnRegistry.loadedAt)
	record.ASNRegistry = asnRecord.Registry
	record.ASNCountryISO = asnRecord.CountryISO
	record.ASNStatus = asnRecord.Status

	if record.ASNAllocated == "" {
		record.ASNAllocated = asnRecord.Allocated
	}
}

// startWorkersLocked starts or replaces all optional background workers.
func (p *Plugin) startWorkersLocked() {
	p.stopWorkersLocked()
	p.startDatabaseRefreshWorkerLocked()
	p.startASNLookupWorkerLocked()
	p.startASNRegistryWorkerLocked()
	p.startPrivacyWorkersLocked()
}

// stopWorkersLocked cancels all active background workers.
func (p *Plugin) stopWorkersLocked() {
	p.stopDatabaseRefreshWorkerLocked()
	p.stopASNLookupWorkerLocked()
	p.stopASNRegistryWorkerLocked()
	p.stopPrivacyWorkersLocked()
}

// startPrivacyWorkersLocked supervises one shared-coordinator loop per remote source.
func (p *Plugin) startPrivacyWorkersLocked() {
	p.stopPrivacyWorkersLocked()

	if p.host == nil || p.privacy == nil {
		return
	}

	engine := p.privacy
	for _, coordinator := range engine.coordinators {
		cancel := goStoppableWorker(p.host, "geoip.privacy."+coordinator.config.ID, func(ctx context.Context) error {
			return p.runPrivacyRefreshLoop(ctx, engine, coordinator)
		})
		p.privacyCancel = append(p.privacyCancel, cancel)
	}
}

// stopPrivacyWorkersLocked cancels every active remote-source coordinator loop.
func (p *Plugin) stopPrivacyWorkersLocked() {
	for _, cancel := range p.privacyCancel {
		cancel()
	}

	p.privacyCancel = nil
}

// startDatabaseRefreshWorkerLocked starts or replaces the optional database refresh worker.
func (p *Plugin) startDatabaseRefreshWorkerLocked() {
	if p.host == nil || p.config.RefreshInterval <= 0 {
		return
	}

	interval := p.config.RefreshInterval
	p.refreshCancel = goStoppableWorker(p.host, "geoip.refresh", func(ctx context.Context) error {
		return p.refreshLoop(ctx, interval)
	})
}

// stopDatabaseRefreshWorkerLocked cancels the active database refresh worker when one exists.
func (p *Plugin) stopDatabaseRefreshWorkerLocked() {
	if p.refreshCancel == nil {
		return
	}

	p.refreshCancel()
	p.refreshCancel = nil
}

// startASNLookupWorkerLocked starts the optional routing snapshot refresh worker.
func (p *Plugin) startASNLookupWorkerLocked() {
	if p.host == nil || !p.config.ASNLookup.Enabled {
		return
	}

	if p.asnLookup == nil {
		p.asnLookup = newASNLookupService()
	}

	config := p.config.ASNLookup
	p.asnRouteCancel = goStoppableWorker(p.host, "geoip."+componentASNLookup, func(ctx context.Context) error {
		return p.asnLookupLoop(ctx, config)
	})
}

// stopASNLookupWorkerLocked cancels the active routing snapshot worker when one exists.
func (p *Plugin) stopASNLookupWorkerLocked() {
	if p.asnRouteCancel == nil {
		return
	}

	p.asnRouteCancel()
	p.asnRouteCancel = nil
}

// startASNRegistryWorkerLocked starts the optional delegated registry refresh worker.
func (p *Plugin) startASNRegistryWorkerLocked() {
	if p.host == nil || !p.config.ASNRegistry.Enabled {
		return
	}

	config := p.config.ASNRegistry
	p.asnCancel = goStoppableWorker(p.host, "geoip.asn_registry", func(ctx context.Context) error {
		return p.asnRegistryLoop(ctx, config)
	})
}

// stopASNRegistryWorkerLocked cancels the active ASN registry refresh worker when one exists.
func (p *Plugin) stopASNRegistryWorkerLocked() {
	if p.asnCancel == nil {
		return
	}

	p.asnCancel()
	p.asnCancel = nil
}

// refreshLoop periodically reloads the configured local database.
func (p *Plugin) refreshLoop(ctx context.Context, interval time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			p.refreshOnce(ctx)
		}
	}
}

// asnLookupLoop refreshes routing prefixes with bounded retries after failed downloads.
func (p *Plugin) asnLookupLoop(ctx context.Context, config asnLookupConfig) error {
	return runASNRefresh(ctx, config.RefreshInterval, func(ctx context.Context) error {
		return p.refreshASNLookupOnce(ctx, config)
	}, p.asnRefreshReporter(asnRoutingFailureMessage))
}

// asnRegistryLoop refreshes registry metadata with the same recovery schedule as routing prefixes.
func (p *Plugin) asnRegistryLoop(ctx context.Context, config asnRegistryConfig) error {
	return runASNRefresh(ctx, config.RefreshInterval, func(ctx context.Context) error {
		return p.refreshASNRegistryOnce(ctx, config)
	}, p.asnRefreshReporter(asnRegistryFailureMessage))
}

// refreshOnce reloads the current database path without replacing state on failure.
//
// A result loaded for a config that was replaced meanwhile is discarded.
func (p *Plugin) refreshOnce(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}

	config, generation, ready := p.refreshTarget()
	if !ready {
		return
	}

	databases, err := p.loadDatabases(ctx, config)
	if err != nil {
		// A worker stopped by Reconfigure or Stop is not a refresh failure.
		if ctx.Err() != nil {
			return
		}

		p.recordLookup(ctx, resultError, 0)
		p.logRefreshFailure(ctx, "geoip database refresh failed", err)

		return
	}

	if !p.swapRefreshedDatabases(ctx, generation, config, databases) {
		closeDatabases(databases)
	}
}

// refreshASNLookupOnce fetches and publishes local ASN routing prefixes.
func (p *Plugin) refreshASNLookupOnce(ctx context.Context, config asnLookupConfig) error {
	snapshot, err := fetchASNLookupSnapshot(ctx, p.asnLookupFetcher(), config.SourceURLs, config.Timeout)
	if err != nil {
		return err
	}

	// Workers are cancelled under the state lock, so checking here excludes a stopped worker.
	p.mu.Lock()
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()

		return err
	}

	lookup := p.asnLookup

	if lookup == nil && config.Enabled {
		lookup = newASNLookupService()
		p.asnLookup = lookup
	}

	logger := p.logger
	p.mu.Unlock()

	if lookup != nil {
		lookup.Swap(snapshot)
	}

	if logger != nil {
		logger.Info(
			ctx,
			"geoip ASN routing loaded",
			pluginapi.LogField{Key: "prefixes", Value: snapshot.Records()},
			pluginapi.LogField{Key: logFieldLoadedAt, Value: snapshot.loadedAt.Format(time.RFC3339)},
		)
	}

	return nil
}

// refreshASNRegistryOnce fetches and publishes delegated ASN registry metadata.
func (p *Plugin) refreshASNRegistryOnce(ctx context.Context, config asnRegistryConfig) error {
	snapshot, err := fetchASNRegistrySnapshot(ctx, p.asnRegistryFetcher(), config.SourceURLs, config.Timeout)
	if err != nil {
		return err
	}

	// Workers are cancelled under the state lock, so checking here excludes a stopped worker.
	p.mu.Lock()
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()

		return err
	}

	p.asnRegistry = snapshot
	logger := p.logger
	p.mu.Unlock()

	if logger != nil {
		logger.Info(
			ctx,
			"geoip ASN registry loaded",
			pluginapi.LogField{Key: "ranges", Value: snapshot.Records()},
			pluginapi.LogField{Key: logFieldLoadedAt, Value: snapshot.loadedAt.Format(time.RFC3339)},
		)
	}

	return nil
}

// closeDatabases releases database resources and intentionally ignores close errors during replacement.
func closeDatabases(databases geoDatabases) {
	closeDatabase(databases.primary)
	closeDatabase(databases.asn)
}

// closeDatabase releases one database resource and intentionally ignores close errors during replacement.
func closeDatabase(database geoDatabase) {
	if database == nil {
		return
	}

	_ = database.Close()
}

// loadDatabases loads the required primary database and the optional ASN database.
func (p *Plugin) loadDatabases(ctx context.Context, config moduleConfig) (geoDatabases, error) {
	primary, err := p.loadDatabase(ctx, config)
	if err != nil {
		return geoDatabases{}, err
	}

	databases := geoDatabases{primary: primary}
	if config.ASNDatabasePath == "" {
		return databases, nil
	}

	asnConfig := config
	asnConfig.DatabasePath = config.ASNDatabasePath
	asnConfig.DatabaseFormat = config.ASNDatabaseFormat

	asn, err := p.loadDatabase(ctx, asnConfig)
	if err != nil {
		closeDatabases(databases)

		return geoDatabases{}, err
	}

	databases.asn = asn

	return databases, nil
}

// loadDatabase loads a configured database through the production or test loader.
func (p *Plugin) loadDatabase(ctx context.Context, config moduleConfig) (geoDatabase, error) {
	loader := p.databaseLoad
	if loader == nil {
		loader = loadConfiguredDatabase
	}

	return loader(ctx, config)
}

// asnLookupFetcher returns the production or test route fetcher.
func (p *Plugin) asnLookupFetcher() asnRouteFetcher {
	if p.asnRouteFetch != nil {
		return p.asnRouteFetch
	}

	return httpASNRouteFetcher{}
}

// asnRegistryFetcher returns the production or test registry fetcher.
func (p *Plugin) asnRegistryFetcher() asnRegistryFetcher {
	if p.asnFetch != nil {
		return p.asnFetch
	}

	return httpASNRegistryFetcher{}
}

// recordLookup records bounded request-time metric labels.
func (p *Plugin) recordLookup(ctx context.Context, result string, duration time.Duration) {
	p.mu.RLock()
	counter := p.lookupCounter
	latency := p.lookupLatency
	p.mu.RUnlock()

	label := pluginapi.LabelValue{Name: metricLabelResult, Value: result}
	if counter != nil {
		counter.Add(ctx, 1, label)
	}

	if latency != nil && duration > 0 {
		latency.Observe(ctx, duration.Seconds(), label)
	}
}

// asnRefreshReporter logs a failed ASN refresh with its bounded failure fields, the consecutive failure count and
// the retry delay. Failures below asnRefreshErrorAfter are warnings; a persisting failure is an error.
func (p *Plugin) asnRefreshReporter(message string) asnRefreshReport {
	return func(ctx context.Context, err error, failures int, retryIn time.Duration) {
		p.writeRefreshFailure(ctx, failures < asnRefreshErrorAfter, message, err,
			pluginapi.LogField{Key: logFieldConsecutiveFailures, Value: failures},
			pluginapi.LogField{Key: logFieldRetryIn, Value: formatRetryDelay(retryIn)})
	}
}

// currentLogger returns the plugin logger under the plugin lock, or nil before Start.
func (p *Plugin) currentLogger() pluginapi.Logger {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.logger
}

// registerMetrics declares the plugin-owned metric handles.
func registerMetrics(metrics pluginapi.Metrics) (pluginapi.Counter, pluginapi.Histogram, pluginapi.Gauge, error) {
	if metrics == nil {
		return nil, nil, nil, fmt.Errorf("plugin metrics facade is nil")
	}

	lookupCounter, err := metrics.Counter(pluginapi.MetricDefinition{
		Name:   metricLookupTotal,
		Help:   "GeoIP environment source lookup attempts.",
		Labels: []string{metricLabelResult},
	})
	if err != nil {
		return nil, nil, nil, err
	}

	lookupLatency, err := metrics.Histogram(pluginapi.MetricDefinition{
		Name:    metricLookupTime,
		Help:    "GeoIP environment source lookup latency.",
		Labels:  []string{metricLabelResult},
		Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1},
	})
	if err != nil {
		return nil, nil, nil, err
	}

	recordGauge, err := metrics.Gauge(pluginapi.MetricDefinition{
		Name:   metricRecords,
		Help:   "Loaded GeoIP database records.",
		Labels: []string{metricLabelState},
	})
	if err != nil {
		return nil, nil, nil, err
	}

	return lookupCounter, lookupLatency, recordGauge, nil
}

// registerPrivacyMetrics declares bounded lifecycle metrics without request identifiers.
func registerPrivacyMetrics(metrics pluginapi.Metrics) (pluginapi.Counter, pluginapi.Gauge, error) {
	refresh, err := metrics.Counter(pluginapi.MetricDefinition{
		Name:   metricPrivacyRefresh,
		Help:   "Privacy source refresh attempts.",
		Labels: []string{metricLabelSource, metricLabelResult},
	})
	if err != nil {
		return nil, nil, err
	}

	entries, err := metrics.Gauge(pluginapi.MetricDefinition{
		Name: metricPrivacyEntries,
		Help: "Published privacy intelligence prefix entries.",
	})
	if err != nil {
		return nil, nil, err
	}

	return refresh, entries, nil
}
