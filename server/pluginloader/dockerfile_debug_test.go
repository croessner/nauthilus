package pluginloader

import (
	"os"
	"strings"
	"testing"
)

const (
	dockerfilePluginSignatureBuildArg      = "ARG REQUIRE_PLUGIN_SIGNATURE=false"
	dockerfilePluginBuildTagsArg           = `ARG BUILD_TAGS=""`
	dockerfileBundledNativePluginsArg      = `ARG BUNDLED_NATIVE_PLUGINS="geoip clickhouse haveibeenpwnd reputation"`
	dockerfilePluginSigningSecretMount     = "--mount=type=secret,id=plugin_signing_private_key"
	dockerfilePluginSigningSecretCheck     = "test -s /run/secrets/plugin_signing_private_key"
	dockerfilePluginSigningCommand         = "./server/pluginloader/cmd/nauthilus-plugin-sign sign"
	dockerfileSignatureEnforcementBuildArg = "signature enforcement build arg"
	dockerfileBuildTagsArgLabel            = "plugin build tags arg"
	dockerfileBundledNativePluginsArgLabel = "bundled native plugin list"
	dockerfileBuildKitSigningSecretMount   = "BuildKit signing secret mount"
	dockerfileRequiredPluginSigningSecret  = "required secret check"
	dockerfileRepoOwnedPluginSigner        = "repo-owned plugin signer"
	dockerfileRuntimePluginCopy            = `COPY --from=builder ["/usr/local/lib/nauthilus/plugins/", "/usr/local/lib/nauthilus/plugins/"]`
	dockerfileNativePGOFlag                = `NATIVE_PGO_FLAG="$(sh ./scripts/native-pgo-flag.sh)"`
	dockerfileNativePGOFlagUse             = `-trimpath "${NATIVE_PGO_FLAG}"`
)

var dockerfileBundledNativePlugins = []string{"geoip", "clickhouse", "haveibeenpwnd", "reputation"}

// TestDockerfileDebugBuildsPluginsWithServerTags prevents debug image plugin ABI drift.
func TestDockerfileDebugBuildsPluginsWithServerTags(t *testing.T) {
	content, err := os.ReadFile("../../Dockerfile.debug")
	if err != nil {
		t.Fatalf("read Dockerfile.debug: %v", err)
	}

	dockerfile := string(content)
	if !strings.Contains(dockerfile, `# syntax=docker/dockerfile:1.7`) {
		t.Fatalf("Dockerfile.debug must opt into BuildKit syntax for secret-mounted plugin signing")
	}

	if !strings.Contains(dockerfile, `cd server && go build -mod=vendor -tags="netgo ${BUILD_TAGS}"`) {
		t.Fatalf("Dockerfile.debug server build must use the netgo tag set")
	}

	assertDockerfileBuildsBundledPlugins(t, dockerfile, "Dockerfile.debug", "go build -mod=vendor -tags=\"netgo ${BUILD_TAGS}\" -buildmode=plugin")

	expectedSigningSnippets := map[string]string{
		dockerfilePluginSignatureBuildArg:                                   dockerfileSignatureEnforcementBuildArg,
		dockerfilePluginBuildTagsArg:                                        dockerfileBuildTagsArgLabel,
		dockerfileBundledNativePluginsArg:                                   dockerfileBundledNativePluginsArgLabel,
		dockerfilePluginSigningSecretMount:                                  dockerfileBuildKitSigningSecretMount,
		dockerfilePluginSigningSecretCheck:                                  dockerfileRequiredPluginSigningSecret,
		dockerfilePluginSigningCommand:                                      dockerfileRepoOwnedPluginSigner,
		"--artifact /usr/local/lib/nauthilus/plugins/${plugin}.so":          "bundled plugin artifact signing input",
		"--signature /usr/local/lib/nauthilus/plugins/${plugin}.so.minisig": "bundled plugin signature output",
		"chmod 0644 /usr/local/lib/nauthilus/plugins/${plugin}.so":          "runtime-readable bundled plugin artifact",
		"chmod 0644 /usr/local/lib/nauthilus/plugins/${plugin}.so.minisig":  "runtime-readable bundled plugin signature",
		dockerfileRuntimePluginCopy:                                         "runtime plugin copy",
	}

	for expected, label := range expectedSigningSnippets {
		if !strings.Contains(dockerfile, expected) {
			t.Fatalf("Dockerfile.debug must include %s", label)
		}
	}
}

// TestDockerfileStableBuildsPluginCapableImage prevents release images without native plugin support.
func TestDockerfileStableBuildsPluginCapableImage(t *testing.T) {
	content, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}

	dockerfile := string(content)
	if !strings.Contains(dockerfile, `# syntax=docker/dockerfile:1.7`) {
		t.Fatalf("Dockerfile must opt into BuildKit syntax for secret-mounted plugin signing")
	}

	if !strings.Contains(dockerfile, `FROM --platform=$TARGETPLATFORM golang:1.27.4-alpine3.24 AS builder`) {
		t.Fatalf("Dockerfile builder must run on the target platform so CGO plugin builds are native")
	}

	if !strings.Contains(dockerfile, "ENV CGO_ENABLED=1") {
		t.Fatalf("Dockerfile must enable CGO so plugin.Open is available in release images")
	}

	if strings.Contains(dockerfile, "FROM scratch") {
		t.Fatalf("Dockerfile release runtime must not be scratch because Go plugins require the dynamic runtime")
	}

	serverBuild := `cd server && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=vendor -tags="netgo ${BUILD_TAGS}"`
	if !strings.Contains(dockerfile, serverBuild) {
		t.Fatalf("Dockerfile server build must use the netgo tag set")
	}

	assertDockerfileBuildsBundledPlugins(t, dockerfile, "Dockerfile", "GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=vendor -tags=\"netgo ${BUILD_TAGS}\" -buildmode=plugin")

	expectedSigningSnippets := map[string]string{
		dockerfilePluginSignatureBuildArg:                                   dockerfileSignatureEnforcementBuildArg,
		dockerfileBundledNativePluginsArg:                                   dockerfileBundledNativePluginsArgLabel,
		dockerfilePluginSigningSecretMount:                                  dockerfileBuildKitSigningSecretMount,
		dockerfilePluginSigningSecretCheck:                                  dockerfileRequiredPluginSigningSecret,
		dockerfilePluginSigningCommand:                                      dockerfileRepoOwnedPluginSigner,
		"--artifact /usr/local/lib/nauthilus/plugins/${plugin}.so":          "bundled plugin artifact signing input",
		"--signature /usr/local/lib/nauthilus/plugins/${plugin}.so.minisig": "bundled plugin signature output",
		"chmod 0644 /usr/local/lib/nauthilus/plugins/${plugin}.so":          "runtime-readable bundled plugin artifact",
		"chmod 0644 /usr/local/lib/nauthilus/plugins/${plugin}.so.minisig":  "runtime-readable bundled plugin signature",
	}

	for expected, label := range expectedSigningSnippets {
		if !strings.Contains(dockerfile, expected) {
			t.Fatalf("Dockerfile must include %s", label)
		}
	}

	if !strings.Contains(dockerfile, dockerfileRuntimePluginCopy) {
		t.Fatalf("Dockerfile must copy native plugins into the release image")
	}
}

// assertDockerfileBuildsBundledPlugins verifies the Dockerfile keeps every bundled plugin on the server tag set and PGO
// profile.
func assertDockerfileBuildsBundledPlugins(t *testing.T, dockerfile string, dockerfileName string, buildCommand string) {
	t.Helper()

	if !strings.Contains(dockerfile, "for plugin in ${BUNDLED_NATIVE_PLUGINS}; do") {
		t.Fatalf("%s must build bundled native plugins through the explicit plugin list", dockerfileName)
	}

	if !strings.Contains(dockerfile, buildCommand) {
		t.Fatalf("%s plugin build must use the same tag set as the server build", dockerfileName)
	}

	assertDockerfileSharesServerPGOProfile(t, dockerfile, dockerfileName, buildCommand)

	for _, plugin := range dockerfileBundledNativePlugins {
		expectedArtifact := "/usr/local/lib/nauthilus/plugins/" + plugin + ".so"
		expectedSignature := expectedArtifact + ".minisig"

		if !strings.Contains(dockerfile, plugin) {
			t.Fatalf("%s must include bundled native plugin %q", dockerfileName, plugin)
		}

		if strings.Contains(dockerfile, expectedArtifact) || strings.Contains(dockerfile, expectedSignature) {
			t.Fatalf("%s must not hard-code %s outside the bundled plugin loop", dockerfileName, plugin)
		}
	}
}

// assertDockerfileSharesServerPGOProfile verifies that the server and every bundled plugin compile with the one flag of
// scripts/native-pgo-flag.sh: a server built with server/default.pgo refuses plugins compiled without it.
func assertDockerfileSharesServerPGOProfile(t *testing.T, dockerfile string, dockerfileName string, pluginBuildCommand string) {
	t.Helper()

	if strings.Count(dockerfile, dockerfileNativePGOFlag) != 2 {
		t.Fatalf("%s must compute the native PGO flag for the server build and for the plugin build", dockerfileName)
	}

	if strings.Count(dockerfile, dockerfileNativePGOFlagUse) != 2 {
		t.Fatalf("%s server and plugin builds must both pass the native PGO flag", dockerfileName)
	}

	if !strings.Contains(dockerfile, pluginBuildCommand+" "+dockerfileNativePGOFlagUse) {
		t.Fatalf("%s plugin build must pass the native PGO flag", dockerfileName)
	}
}

// TestDockerfileDebugLeavesReputationWorkerToStableImage pins the intentional packaging split: the worker is
// built and shipped only by the stable image, and the debug image keeps the documented reason in its header.
func TestDockerfileDebugLeavesReputationWorkerToStableImage(t *testing.T) {
	debug, err := os.ReadFile("../../Dockerfile.debug")
	if err != nil {
		t.Fatalf("read Dockerfile.debug: %v", err)
	}

	stable, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}

	if strings.Contains(string(debug), "reputation_worker") || strings.Contains(string(debug), "/reputation-worker") {
		t.Fatal("Dockerfile.debug must not build or copy the reputation-worker; it ships only in the stable image")
	}

	if !strings.Contains(string(debug), "The reputation-worker executable") {
		t.Fatal("Dockerfile.debug must document why the reputation-worker is absent")
	}

	if !strings.Contains(string(stable), "-o /build/reputation-worker ./contrib/plugins/reputation") ||
		!strings.Contains(string(stable), `COPY --from=builder ["/build/reputation-worker"`) {
		t.Fatal("Dockerfile must build and ship the reputation-worker")
	}
}

// TestDockerfilesSignBundledPluginsWithMLDSAWhenKeyPresent keeps the optional ML-DSA signature next to the Ed25519
// signature in both images; a failing signing step must fail the build.
func TestDockerfilesSignBundledPluginsWithMLDSAWhenKeyPresent(t *testing.T) {
	expectedSnippets := map[string]string{
		"--mount=type=secret,id=plugin_mldsa_signing_private_key":       "BuildKit ML-DSA signing secret mount",
		"if [ -s /run/secrets/plugin_mldsa_signing_private_key ]; then": "optional ML-DSA secret check",
		"--format mldsa": "ML-DSA signature format",
		"--signature /usr/local/lib/nauthilus/plugins/${plugin}.so.mldsa":         "bundled plugin ML-DSA signature output",
		"--private-key-file /run/secrets/plugin_mldsa_signing_private_key":        "ML-DSA signing key input",
		"chmod 0644 /usr/local/lib/nauthilus/plugins/${plugin}.so.mldsa":          "runtime-readable bundled plugin ML-DSA signature",
		"set -e; \\\n    if [ \"${REQUIRE_PLUGIN_SIGNATURE}\" = \"true\" ]; then": "fail-fast signing step",
	}

	for _, name := range []string{"Dockerfile", "Dockerfile.debug"} {
		content, err := os.ReadFile("../../" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}

		for expected, label := range expectedSnippets {
			if !strings.Contains(string(content), expected) {
				t.Fatalf("%s must include %s", name, label)
			}
		}
	}
}
