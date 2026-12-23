#!/usr/bin/env python3
"""Verify that repository-wide Make targets never operate on vendored packages."""

from pathlib import Path
import re
import unittest


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
MAKEFILE_PATH = REPOSITORY_ROOT / "Makefile"
GO_COMMAND_TARGETS = ("fix", "vet", "test", "race", "msan")
GOVULNCHECK_EXCEPTIONS = ("github.com/croessner/nauthilus/v4/contrib/saml2testclient",)


def makefile_recipe(makefile: str, target: str) -> str:
    """Return the recipe lines declared directly below a Make target."""
    lines = makefile.splitlines()
    target_pattern = re.compile(rf"^{re.escape(target)}(?:\s+[^:]*)?:")

    for index, line in enumerate(lines):
        if not target_pattern.match(line):
            continue

        recipe = []

        for candidate in lines[index + 1 :]:
            if candidate.startswith("\t"):
                recipe.append(candidate.strip())
                continue

            if candidate.strip() == "":
                continue

            break

        return "\n".join(recipe)

    raise AssertionError(f"Make target not found: {target}")


def makefile_dependencies(makefile: str, target: str) -> tuple[str, ...]:
    """Return the dependency names declared for a Make target."""
    target_pattern = re.compile(rf"^{re.escape(target)}:[ \t]*([^\n#]*)", re.MULTILINE)
    match = target_pattern.search(makefile)

    if match is None:
        raise AssertionError(f"Make target not found: {target}")

    return tuple(match.group(1).split())


class MakefilePackageScopeTest(unittest.TestCase):
    """Keep package-wide Make targets on one explicit non-vendor package set."""

    @classmethod
    def setUpClass(cls) -> None:
        """Load the canonical Makefile once for all contract checks."""
        cls.makefile = MAKEFILE_PATH.read_text(encoding="utf-8")

    def test_shared_package_list_excludes_vendor(self) -> None:
        """Require the shared package query to filter vendored and copied third-party package paths."""
        self.assertRegex(
            self.makefile,
            r"(?m)^GO_PACKAGES\s*[:?+]?=\s*\$\(shell GOEXPERIMENT=\$\(GOEXPERIMENT\) go list \./\.\.\. \| grep -Ev '/vendor/\|/internal/thirdparty/'\)$",
        )

        self.assertRegex(
            self.makefile,
            r"(?m)^GO_PACKAGE_DIRS\s*[:?+]?=.*\$\(shell GOEXPERIMENT=\$\(GOEXPERIMENT\) go list .*\$\(GO_PACKAGES\)\).*$",
        )

    def test_goexperiment_is_defined_before_package_discovery(self) -> None:
        """Keep the required Go experiment defined before package discovery."""
        export_offset = self.makefile.index("export GOEXPERIMENT := runtimesecret")
        package_list_offset = self.makefile.index("GO_PACKAGES = $(shell GOEXPERIMENT=")

        self.assertLess(export_offset, package_list_offset)

    def test_scoped_targets_use_shared_package_list(self) -> None:
        """Require every repository-wide analysis target to reuse GO_PACKAGES."""
        for target in GO_COMMAND_TARGETS:
            with self.subTest(target=target):
                recipe = makefile_recipe(self.makefile, target)

                self.assertIn("$(GO_PACKAGES)", recipe)
                self.assertNotIn("./...", recipe)

        lint_recipe = makefile_recipe(self.makefile, "lint")

        self.assertIn("$(GO_PACKAGE_DIRS)", lint_recipe)
        self.assertNotIn("./...", lint_recipe)

        guardrails_recipe = makefile_recipe(self.makefile, "guardrails")

        self.assertIn("$(GO_PACKAGES)", guardrails_recipe)
        self.assertNotIn("./...", guardrails_recipe)

    def test_guardrails_run_the_shared_lint_target(self) -> None:
        """Keep one lint command: guardrails depends on lint instead of repeating it."""
        self.assertIn("lint", makefile_dependencies(self.makefile, "guardrails"))
        self.assertNotIn("$(GOLANGCI_LINT) run", makefile_recipe(self.makefile, "guardrails"))

    def test_govulncheck_scans_shared_packages_minus_documented_exceptions(self) -> None:
        """Keep govulncheck on GO_PACKAGES and allow only the reviewed non-server exceptions."""
        recipe = makefile_recipe(self.makefile, "govulncheck")

        self.assertIn("$(GOVULNCHECK_PACKAGES)", recipe)
        self.assertNotIn("./...", recipe)
        self.assertRegex(
            self.makefile,
            r"(?m)^GOVULNCHECK_PACKAGES\s*=\s*\$\(filter-out \$\(GOVULNCHECK_EXCLUDED_PACKAGES\),\$\(GO_PACKAGES\)\)$",
        )

        match = re.search(r"(?m)^GOVULNCHECK_EXCLUDED_PACKAGES\s*=\s*(.*)$", self.makefile)

        self.assertIsNotNone(match)
        self.assertEqual(tuple(match.group(1).split()), GOVULNCHECK_EXCEPTIONS)

        for package in GOVULNCHECK_EXCEPTIONS:
            self.assertNotIn("/server", package)

    def test_build_does_not_mutate_sources(self) -> None:
        """Keep the normal build path independent from the mutating fix target."""
        self.assertNotIn("fix", makefile_dependencies(self.makefile, "build"))


if __name__ == "__main__":
    unittest.main()
