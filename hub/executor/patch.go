package executor

import "github.com/metacubex/mihomo/config"

type ProviderLoadedHook func(providerName string)

var DefaultProviderLoadedHook ProviderLoadedHook

var DefaultConfigFileHook func(path string, raw *config.RawConfig)
