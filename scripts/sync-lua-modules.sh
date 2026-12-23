#!/usr/bin/env bash
# Regenerates internal/thirdparty from the pinned upstream releases of the GopherLua module libraries.
#
# The upstream libraries import github.com/yuin/gopher-lua. Nauthilus runs Lua on github.com/croessner/gopher-lua-jit,
# and a replace directive in go.mod would make "go install <module>@<version>" fail. The copies therefore differ from
# upstream in their import paths, and in one format string that "go test ./..." rejects.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
target_root="${1:-${repo_root}/internal/thirdparty}"
module_path="github.com/croessner/nauthilus/v4/internal/thirdparty"

# Upstream module, pinned version, and directory below internal/thirdparty.
modules=(
  "github.com/vadv/gopher-lua-libs v0.8.0 gopher-lua-libs"
  "github.com/cjoudrey/gluahttp v0.0.0-20201111170219-25003d9adfa9 gluahttp"
  "github.com/tengattack/gluacrypto v0.0.0-20240324200146-54b58c95c255 gluacrypto"
  "github.com/yuin/gluamapper v0.0.0-20150323120927-d836955830e7 gluamapper"
)

# copy_module copies the non-test Go sources, the Lua sources, and the license of one upstream module.
copy_module() {
  local source_dir="$1" target_dir="$2" file

  rm -rf "${target_dir}"

  (cd "${source_dir}" && find . -type f \( -name '*.go' -o -name '*.lua' -o -name 'LICENSE*' \) \
    ! -name '*_test.go' ! -path './gluacrypto.go' ! -path '*/test/*' ! -path '*/testdata/*' ! -path './cmd/glua-libs/*' \
    ! -path '*/tests/*' ! -path '*/examples/*') |
    while read -r file; do
      mkdir -p "${target_dir}/$(dirname "${file}")"
      cat "${source_dir}/${file}" >"${target_dir}/${file}"
    done
}

# rewrite_imports points the copied sources at the JIT engine and at the sibling copies.
rewrite_imports() {
  find "$1" -type f -name '*.go' -exec perl -pi -e "
    s{\"github\\.com/yuin/gopher-lua(?=[\"/])}{\"github.com/croessner/gopher-lua-jit}g;
    s{\"github\\.com/(?:vadv|cjoudrey|tengattack|yuin)/(gopher-lua-libs|gluahttp|gluacrypto|gluamapper)(?=[\"/])}{\"${module_path}/\$1}g;
  " {} +
}

# fix_format_strings passes an already formatted error text as an argument instead of as a format string.
fix_format_strings() {
  perl -pi -e 's{RaiseError\(fmt\.Sprintf\(}{RaiseError("%s", fmt.Sprintf(}' "$1/gopher-lua-libs/yaml/api.go"
}

work_dir="$(mktemp -d)"
trap 'rm -rf "${work_dir}"' EXIT

for entry in "${modules[@]}"; do
  read -r module version name <<<"${entry}"
  source_dir="$(cd "${work_dir}" && GOFLAGS=-mod=mod go mod download -json "${module}@${version}" |
    sed -n 's/^[[:space:]]*"Dir": "\(.*\)",\{0,1\}$/\1/p')"
  copy_module "${source_dir}" "${target_root}/${name}"
  rewrite_imports "${target_root}/${name}"
done

fix_format_strings "${target_root}"
gofmt -w "${target_root}"
