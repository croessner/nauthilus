The following libraries are used in this project:

| Source                                                                            | License      |
|-----------------------------------------------------------------------------------|--------------|
| [github.com/DmitriyVTitov/size](http://github.com/DmitriyVTitov/size)             | MIT          |
| [github.com/coreos/go-oidc](http://github.com/coreos/go-oidc)/v3                  | Apache-2.0   |
| [github.com/cjoudrey/gluahttp](http://github.com/cjoudrey/gluahttp)               | MIT          |
| [github.com/croessner/gopher-lua-jit](http://github.com/croessner/gopher-lua-jit) | MIT          |
| [github.com/dspinhirne/netaddr-go](http://github.com/dspinhirne/netaddr-go)       | Apache-2.0   |
| [github.com/emersion/go-imap](http://github.com/emersion/go-imap)                 | MIT          |
| [github.com/emersion/go-smtp](http://github.com/emersion/go-smtp)                 | MIT          |
| [github.com/gin-contrib/pprof](http://github.com/gin-contrib/pprof)               | MIT          |
| [github.com/gin-contrib/sessions](http://github.com/gin-contrib/sessions)         | MIT          |
| [github.com/gin-gonic/gin](http://github.com/gin-gonic/gin)                       | MIT          |
| [github.com/go-kit/log](http://github.com/go-kit/log)                             | MIT          |
| [github.com/go-ldap/ldap](http://github.com/go-ldap/ldap)/v3                      | MIT          |
| [github.com/go-webauthn/webauthn](http://github.com/go-webauthn/webauthn)         | BSD 3-Clause |
| [github.com/gwatts/gin-adapter](http://github.com/gwatts/gin-adapter)             | MIT          |
| [github.com/justinas/nosurf](http://github.com/justinas/nosurf)                   | MIT          |
| [github.com/mackerelio/go-osstat](http://github.com/mackerelio/go-osstat)         | Apache-2.0   |
| [github.com/mitchellh/mapstructure](http://github.com/mitchellh/mapstructure)     | MIT          |
| [github.com/nicksnyder/go-i18n](http://github.com/nicksnyder/go-i18n)/v2          | MIT          |
| [github.com/patrickmn/go-cache](http://github.com/patrickmn/go-cache)             | MIT          |
| [github.com/pires/go-proxyproto](http://github.com/pires/go-proxyproto)           | Apache-2.0   |
| [github.com/pquerna/otp](http://github.com/pquerna/otp)                           | Apache-2.0   |
| [github.com/prometheus/client_golang](http://github.com/prometheus/client_golang) | Apache-2.0   |
| [github.com/prometheus/client_model](http://github.com/prometheus/client_model)   | Apache-2.0   |
| [github.com/redis/go-redis](http://github.com/redis/go-redis)/v9                  | BSD-2-Clause |
| [github.com/segmentio/ksuid](http://github.com/segmentio/ksuid)                   | MIT          |
| [github.com/simia-tech/crypt](http://github.com/simia-tech/crypt)                 | Apache-2.0   |
| [github.com/spf13/pflag](http://github.com/spf13/pflag)                           | BSD-3-Clause |
| [github.com/spf13/viper](http://github.com/spf13/viper)                           | MIT          |
| [github.com/tengattack/gluacrypto](http://github.com/tengattack/gluacrypto)       | MIT          |
| [github.com/vadv/gopher-lua-libs](http://github.com/vadv/gopher-lua-libs)         | BSD-3-Clause |
| [github.com/yuin/gluamapper](http://github.com/yuin/gluamapper)                   | MIT          |
| [github.com/yuin/gopher-lua](http://github.com/yuin/gopher-lua)                   | MIT          |
| [go.uber.org/zap](http://go.uber.org/zap)                                         | MIT          |
| [golang.org/x/net](http://golang.org/x/net)                                       | BSD-3-Clause |
| [golang.org/x/oauth2](http://golang.org/x/oauth2)                                 | BSD-3-Clause |
| [golang.org/x/text](http://golang.org/x/text)                                     | BSD-3-Clause |

The sources below `internal/thirdparty` are copies of `gopher-lua-libs`, `gluahttp`, `gluacrypto`, and `gluamapper`
with changed import paths; each directory keeps its upstream license.

SBOM (Software Bill of Materials):

- Generate SBOMs via `make sbom` (source and Docker image).
- Output files are written to `sbom/` as pretty-printed SPDX JSON:
    - `nauthilus-source.spdx.json`
    - `nauthilus-image.spdx.json`
- The script `scripts/sbom.sh` uses `syft` and can be customized via Makefile variables.

Many thanks to all these projects!