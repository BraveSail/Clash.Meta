package main

import (
	"os"
	"strings"

	"github.com/metacubex/mihomo/component/hubprofile"
	meshident "github.com/metacubex/mihomo/component/mesh"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// builtInHub selects the runtime Hub or the legacy linked default.
func builtInHub() *hubprofile.Config {
	hubURL := strings.TrimSpace(os.Getenv("HUB_URL"))
	if hubURL == "" {
		hubURL = C.HubURL
	}
	if hubURL == "" {
		return nil
	}
	identity := meshident.Derive()
	if identity.ID == "" {
		log.Warnln("[Profile] no local device identity for the configured Hub")
		return nil
	}
	return &hubprofile.Config{
		URL: hubURL,
		ID:  identity.ID,
		Keep: map[string]any{
			"mesh.directory-id": identity.ID,
			"mesh.device-name":  identity.Name,
			"mesh.device-os":    identity.OS,
		},
	}
}
