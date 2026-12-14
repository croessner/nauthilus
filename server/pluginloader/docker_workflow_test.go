package pluginloader

import (
	"os"
	"strings"
	"testing"
)

const (
	dockerWorkflowPluginSigningSecret      = "NAUTHILUS_PLUGIN_SIGNING_KEY_B64"
	dockerWorkflowPluginMLDSASigningSecret = "NAUTHILUS_PLUGIN_MLDSA_SIGNING_KEY_B64"
)

// readDockerWorkflow returns the content of one workflow file below .github/workflows.
func readDockerWorkflow(t *testing.T, name string) string {
	t.Helper()

	content, err := os.ReadFile("../../.github/workflows/" + name)
	if err != nil {
		t.Fatalf("read %s workflow: %v", name, err)
	}

	return string(content)
}

// requireDockerWorkflowSnippets fails when a workflow lacks one of the snippets, which are keyed to their label.
func requireDockerWorkflowSnippets(t *testing.T, name string, expectedSnippets map[string]string) string {
	t.Helper()

	workflow := readDockerWorkflow(t, name)

	for expected, label := range expectedSnippets {
		if !strings.Contains(workflow, expected) {
			t.Fatalf("%s workflow must include %s", name, label)
		}
	}

	return workflow
}

// TestDockerBuildPushUsesNativeRunnersForDefaultMultiarch prevents slow QEMU-only release image builds.
func TestDockerBuildPushUsesNativeRunnersForDefaultMultiarch(t *testing.T) {
	requireDockerWorkflowSnippets(t, "docker-build-push.yaml", map[string]string{
		"ubuntu-24.04-arm":                                                   "arm64 hosted runner",
		"platform: linux/arm64":                                              "arm64 platform",
		"platform: linux/amd64":                                              "amd64 platform",
		"push-by-digest=true":                                                "per-platform digest push",
		"docker buildx imagetools create":                                    "manifest merge",
		"build_args":                                                         "reusable build args input",
		"build-args: ${{ inputs.build_args }}":                               "docker action build args forwarding",
		dockerWorkflowPluginSigningSecret:                                    "plugin signing secret input",
		"plugin_signing_private_key=PLUGIN_SIGNING_PRIVATE_KEY":              "plugin signing BuildKit secret mapping",
		"index:${annotation#index,manifest:}":                                "index-only annotation normalization",
		"inputs.platforms == 'linux/amd64,linux/arm64'":                      "default multiarch guard",
		"inputs.platforms != 'linux/amd64,linux/arm64'":                      "legacy fallback guard",
		"actions/upload-artifact@bbbca2ddaa5d8feaa63e36b76fdaad77386f024f":   "pinned digest upload",
		"actions/download-artifact@70fc10c6e5e1ce46ad2ea6f2b72d43f7d47b13c3": "pinned digest download",
	})
}

// TestDockerStableBuildRequiresSignedPlugins prevents publishing unsigned bundled release plugins.
func TestDockerStableBuildRequiresSignedPlugins(t *testing.T) {
	requireDockerWorkflowSnippets(t, "docker-stable-build.yaml", map[string]string{
		dockerWorkflowPluginSigningSecret: "required signing key secret",
		"required: true":                  "required workflow secret",
		"build_args: |":                   "stable build args",
		"REQUIRE_PLUGIN_SIGNATURE=true":   "stable signature enforcement build arg",
	})
}

// TestDockerFeaturesBuildRequiresSignedPlugins keeps the debug image verifier-compatible.
func TestDockerFeaturesBuildRequiresSignedPlugins(t *testing.T) {
	requireDockerWorkflowSnippets(t, "docker-features.yaml", map[string]string{
		"dockerfile_path: Dockerfile.debug": "debug Dockerfile selection",
		"build_args: |":                     "debug build args",
		"REQUIRE_PLUGIN_SIGNATURE=true":     "debug signature enforcement build arg",
	})
}

// TestDockerFeaturesBuildPublishesBranchScopedTags keeps project branches from overwriting the development tags.
func TestDockerFeaturesBuildPublishesBranchScopedTags(t *testing.T) {
	workflow := requireDockerWorkflowSnippets(t, "docker-features.yaml", map[string]string{
		"      - features\n":                                    "development branch trigger",
		"      - feature/**\n":                                  "project branch trigger",
		"python3 scripts/branch_image_tag.py \"${BRANCH}\"":     "tested branch-to-tag mapping",
		"BRANCH: ${{ github.ref_name }}":                        "branch name passed through the environment",
		"nauthilus:${{ needs.tag.outputs.name }}\n":             "branch-scoped image tag",
		"nauthilus:${{ needs.tag.outputs.name }}-dbg\n":         "branch-scoped debug image tag",
		"NAUTHILUS_VERSION=${{ needs.tag.outputs.name }}-dbg\n": "branch-scoped server version",
		"org.opencontainers.image.revision=${{ github.sha }}\n": "commit label",
		"group: development-docker-${{ github.ref }}\n":         "one running build per branch",
		"    needs: tag\n":                                      "build after the tag is resolved",
		"      name: ${{ steps.resolve.outputs.name }}\n":       "tag job output",
	})

	for _, fixed := range []string{"nauthilus:dev\n", "nauthilus:dev-dbg\n"} {
		if strings.Contains(workflow, fixed) {
			t.Fatalf("docker-features workflow must not publish the fixed tag %q for every branch", strings.TrimSpace(fixed))
		}
	}
}

// TestDebugImageReportsTheVersionGivenByTheWorkflow keeps images of different branches distinguishable at runtime.
func TestDebugImageReportsTheVersionGivenByTheWorkflow(t *testing.T) {
	content, err := os.ReadFile("../../Dockerfile.debug")
	if err != nil {
		t.Fatalf("read Dockerfile.debug: %v", err)
	}

	for _, expected := range []string{"ARG NAUTHILUS_VERSION=dev-dbg\n", "-X main.version=${NAUTHILUS_VERSION} "} {
		if !strings.Contains(string(content), expected) {
			t.Fatalf("Dockerfile.debug must include %q", expected)
		}
	}
}

// TestDockerWorkflowsPassOptionalMLDSASigningSecret forwards the optional ML-DSA build key to BuildKit.
func TestDockerWorkflowsPassOptionalMLDSASigningSecret(t *testing.T) {
	expected := map[string][]string{
		"docker-build-push.yaml": {
			dockerWorkflowPluginMLDSASigningSecret + ":\n        required: false",
			"PLUGIN_MLDSA_SIGNING_PRIVATE_KEY: ${{ secrets." + dockerWorkflowPluginMLDSASigningSecret + " }}",
			"plugin_mldsa_signing_private_key=PLUGIN_MLDSA_SIGNING_PRIVATE_KEY",
		},
		"docker-stable-build.yaml": {
			dockerWorkflowPluginMLDSASigningSecret + ":\n        required: false",
		},
	}

	for name, snippets := range expected {
		content := readDockerWorkflow(t, name)

		for _, snippet := range snippets {
			if strings.Count(content, snippet) == 0 {
				t.Fatalf("%s must include %q", name, snippet)
			}
		}
	}
}
