package main

import (
	"context"
	"os"

	"github.com/metacubex/mihomo/common/yaml"
	"github.com/metacubex/mihomo/component/hubprofile"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/log"
)

// startHubProfile puts the hub channel into service when the configuration
// that was just loaded asks for one, and returns how to stop it.
//
// The YAML it receives is parsed and switched in through the executor, the
// same way any other configuration change is, so a pushed profile takes effect
// exactly as the app's own updates do.
func startHubProfile() func() {
	block := hubBlockFromConfig()
	if !block.Enabled() {
		return func() {}
	}
	if err := block.Validate(); err != nil {
		log.Warnln("[Profile] the hub block is incomplete, staying on the file: %s", err.Error())
		return func() {}
	}

	ctx, cancel := context.WithCancel(context.Background())
	var last [32]byte
	client, err := hubprofile.NewStaged(*block, func(pulled []byte, persist func() error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		digest, err := config.ProfileWithoutMesh(pulled)
		if err != nil {
			return err
		}
		raw, err := config.UnmarshalRawConfig(pulled)
		if err != nil {
			return err
		}
		if raw.Mesh != nil && raw.Mesh.DirectoryID == "" {
			raw.Mesh.DirectoryID = block.ID
		}
		if last == digest {
			candidate, e := config.PrepareMesh(raw.Mesh, config.MeshBlocked(raw))
			if e != nil {
				return e
			}
			if ctx.Err() != nil {
				candidate.Close()
				return ctx.Err()
			}
			return executor.ApplyMesh(candidate, persist)
		}
		parsed, err := config.ParseRawConfig(raw)
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			parsed.MeshSession.Close()
			return ctx.Err()
		}
		if err = hub.ApplyStaged(parsed, persist); err != nil {
			return err
		}
		last = digest
		return nil
	})
	if err != nil {
		log.Warnln("[Profile] %s", err.Error())
		cancel()
		return func() {}
	}
	log.Infoln("[Profile] this device takes its configuration from %s as %q", block.URL, block.ID)
	client.Start(ctx)
	return cancel
}

// hubBlockFromConfig reads the hub block out of the configuration the core was
// started with - from the bytes when they were given inline, and from the file
// otherwise.
//
// It is read from the raw configuration rather than the parsed one: the parsed
// configuration keeps only what the core runs, and this block describes how the
// core is to be kept up to date, which is not part of that.
func hubBlockFromConfig() *hubprofile.Config {
	if len(configBytes) != 0 {
		var raw config.RawConfig
		if err := yaml.Unmarshal(configBytes, &raw); err != nil {
			log.Debugln("[Profile] the configuration could not be read for a hub block: %s", err.Error())
			return nil
		}
		if raw.Hub != nil && raw.Hub.URL != "" {
			return raw.Hub
		}
		return builtInHub()
	}
	buf, err := os.ReadFile(C.Path.Config())
	if err != nil {
		log.Debugln("[Profile] the configuration file could not be read for a hub block: %s", err.Error())
		return nil
	}
	var raw config.RawConfig
	if err := yaml.Unmarshal(buf, &raw); err != nil {
		log.Debugln("[Profile] the configuration file could not be read for a hub block: %s", err.Error())
		return nil
	}
	if raw.Hub != nil && raw.Hub.URL != "" {
		return raw.Hub
	}
	return builtInHub()
}
