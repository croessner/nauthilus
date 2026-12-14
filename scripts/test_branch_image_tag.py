#!/usr/bin/env python3
"""Verify which development image tag each branch publishes."""

import contextlib
import io
import unittest

from branch_image_tag import BranchImageTagError, main, resolve_image_tag


class ResolveImageTagTest(unittest.TestCase):
    """Covers the branch-to-tag mapping used by the development image workflow."""

    def test_publishing_branches_map_to_their_tag(self) -> None:
        cases = {
            "features": "dev",
            "feature/dynconfig": "dynconfig",
            "feature/idp-passkeys": "idp-passkeys",
            "feature/2fa-rework": "2fa-rework",
            "feature/2-factor": "2-factor",
            "feature/v2-api": "v2-api",
            "feature/lua_api.next": "lua_api.next",
        }

        for branch, expected in cases.items():
            with self.subTest(branch=branch):
                self.assertEqual(resolve_image_tag(branch), expected)

    def test_other_branches_do_not_publish(self) -> None:
        for branch in ("main", "release/4.1", "feature", "features/dynconfig", "fix/feature/dynconfig"):
            with self.subTest(branch=branch):
                with self.assertRaises(BranchImageTagError):
                    resolve_image_tag(branch)

    def test_release_tag_shapes_are_rejected(self) -> None:
        # The shapes docker-stable-build.yaml publishes, with and without the v prefix of older releases.
        tags = (
            "latest",
            "v4",
            "v4.2",
            "v4.2.0",
            "v4.2.0-rc.1",
            "v3.1.0-beta.50",
            "v4.2.0-rebuild-20261214",
            "4",
            "4.2",
            "4.2.0",
            "4.2.0-rc.1",
        )

        for tag in tags:
            with self.subTest(tag=tag):
                with self.assertRaises(BranchImageTagError):
                    resolve_image_tag("feature/" + tag)

    def test_reserved_and_malformed_tags_are_rejected(self) -> None:
        branches = (
            "feature/dev",
            "feature/stable",
            "feature/dynconfig-dbg",
            "feature/idp/passkeys",
            "feature/idp/dbg",
            "feature/DynConfig",
            "feature/",
            "feature/-leading-dash",
            "feature/with space",
            "feature/" + "a" * 121,
        )

        for branch in branches:
            with self.subTest(branch=branch):
                with self.assertRaises(BranchImageTagError):
                    resolve_image_tag(branch)

    def test_longest_project_tag_leaves_room_for_the_debug_suffix(self) -> None:
        tag = resolve_image_tag("feature/" + "a" * 120)

        self.assertLessEqual(len(tag + "-dbg"), 128)


class MainTest(unittest.TestCase):
    """Covers the exit code and the standard output the workflow step relies on."""

    def test_exit_code_and_output(self) -> None:
        cases = {
            ("feature/dynconfig",): (0, "dynconfig\n"),
            ("features",): (0, "dev\n"),
            ("main",): (1, ""),
            ("feature/latest",): (1, ""),
            (): (2, ""),
            ("features", "extra"): (2, ""),
        }

        for arguments, expected in cases.items():
            with self.subTest(arguments=arguments):
                output = io.StringIO()

                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                    status = main(list(arguments))

                self.assertEqual((status, output.getvalue()), expected)


if __name__ == "__main__":
    unittest.main()
