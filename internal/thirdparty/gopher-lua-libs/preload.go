package libs

import (
	lua "github.com/croessner/gopher-lua-jit"
	plugin "github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/plugin"
)

// Preload preload all gopher lua packages
func Preload(L *lua.LState) {
	plugin.PreloadAll(L)
}
