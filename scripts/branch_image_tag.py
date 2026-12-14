#!/usr/bin/env python3
"""Resolve the development image tag that a pushed branch publishes."""

from __future__ import annotations

import re
import sys

DEVELOPMENT_BRANCH = "features"
DEVELOPMENT_TAG = "dev"
PROJECT_BRANCH_PREFIX = "feature/"
DEBUG_TAG_SUFFIX = "-dbg"

# The development tag, the tag of the stable release workflow, and a name kept free for the release line.
RESERVED_TAGS = frozenset({DEVELOPMENT_TAG, "latest", "stable"})

# Stable releases publish the version, its major and minor aliases, and a full version with a prerelease or
# rebuild suffix. A name such as 2fa-rework or v2-api is none of these.
RELEASE_TAG_PATTERN = re.compile(r"v?[0-9]+(\.[0-9]+){0,2}|v?[0-9]+\.[0-9]+\.[0-9]+-.*")

# The length leaves room for the debug suffix within the registry limit of 128 characters.
TAG_PATTERN = re.compile(r"[a-z0-9][a-z0-9_.-]{0,119}")


class BranchImageTagError(ValueError):
    """Reports a branch that must not publish a development image."""


def resolve_image_tag(branch: str) -> str:
    """Return the image tag of the development branch, or of a project branch directly below feature/.

    A project branch publishes its own name. A nested name is rejected instead of flattened, so that two
    branches can never share one tag.
    """
    if branch == DEVELOPMENT_BRANCH:
        return DEVELOPMENT_TAG

    if not branch.startswith(PROJECT_BRANCH_PREFIX):
        raise BranchImageTagError(f"branch {branch!r} does not publish a development image")

    tag = branch[len(PROJECT_BRANCH_PREFIX) :]
    _validate_project_tag(branch, tag)

    return tag


def _validate_project_tag(branch: str, tag: str) -> None:
    """Reject a project tag that is malformed or would overwrite a tag another workflow owns."""
    if not TAG_PATTERN.fullmatch(tag):
        raise BranchImageTagError(
            f"branch {branch!r} names {tag!r}, which is not a lower-case image tag of at most 120 characters"
        )

    if tag in RESERVED_TAGS or RELEASE_TAG_PATTERN.fullmatch(tag):
        raise BranchImageTagError(f"branch {branch!r} names the reserved image tag {tag!r}")

    if tag.endswith(DEBUG_TAG_SUFFIX):
        raise BranchImageTagError(
            f"branch {branch!r} names {tag!r}, which collides with the debug tag of another branch"
        )


def main(arguments: list[str]) -> int:
    """Print the image tag of the branch given as the only argument."""
    if len(arguments) != 1:
        print("usage: branch_image_tag.py <branch>", file=sys.stderr)

        return 2

    try:
        print(resolve_image_tag(arguments[0]))
    except BranchImageTagError as error:
        print(error, file=sys.stderr)

        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
