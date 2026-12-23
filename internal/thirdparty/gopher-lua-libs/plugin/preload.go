package plugin

import (
	lua "github.com/croessner/gopher-lua-jit"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/argparse"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/aws/cloudwatch"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/base64"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/bit"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/cert_util"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/chef"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/cmd"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/crypto"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/db"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/filepath"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/goos"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/hex"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/http"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/humanize"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/inspect"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/ioutil"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/json"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/log"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/pb"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/pprof"
	prometheus "github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/prometheus/client"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/regexp"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/runtime"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/shellescape"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/stats"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/storage"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/strings"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/tac"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/tcp"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/telegram"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/template"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/time"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/xmlpath"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/yaml"
	"github.com/croessner/nauthilus/v4/internal/thirdparty/gopher-lua-libs/zabbix"
)

// PreloadAll preload all gopher lua packages - note it's needed here to prevent circular deps between plugin and libs
func PreloadAll(L *lua.LState) {
	Preload(L)

	argparse.Preload(L)
	base64.Preload(L)
	bit.Preload(L)
	cert_util.Preload(L)
	chef.Preload(L)
	cloudwatch.Preload(L)
	cmd.Preload(L)
	crypto.Preload(L)
	db.Preload(L)
	filepath.Preload(L)
	goos.Preload(L)
	hex.Preload(L)
	http.Preload(L)
	humanize.Preload(L)
	inspect.Preload(L)
	ioutil.Preload(L)
	json.Preload(L)
	log.Preload(L)
	pb.Preload(L)
	pprof.Preload(L)
	prometheus.Preload(L)
	regexp.Preload(L)
	runtime.Preload(L)
	shellescape.Preload(L)
	stats.Preload(L)
	storage.Preload(L)
	strings.Preload(L)
	tac.Preload(L)
	tcp.Preload(L)
	telegram.Preload(L)
	template.Preload(L)
	time.Preload(L)
	xmlpath.Preload(L)
	yaml.Preload(L)
	zabbix.Preload(L)
}
