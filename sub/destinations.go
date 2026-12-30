package sub

import (
	"encoding/json"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/destination"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// exitSetting marks the inbound copy of a destination entry with the name of its exit.
const exitSetting = "~exit"

// exitNames holds the names of the exits by id, read once, and only if a client has ticks.
type exitNames map[string]string

func (e *exitNames) get() exitNames {
	if *e == nil {
		*e = exitNames{}
		exits, err := (&service.XrayService{}).Exits()
		if err != nil {
			logger.Warning("sub: unable to read the exits, leaving out destinations:", err)
		}
		for _, exit := range exits {
			(*e)[exit.ID] = exit.Name
		}
	}
	return *e
}

type destinationEntry struct {
	inbound *model.Inbound
	client  model.Client
}

// destinations returns what to export for a client of an inbound: the client itself, or
// with ticks one entry per ticked exit that still exists and nothing else, so that no
// entry leaves through a way the user did not choose.
func destinations(inbound *model.Inbound, client model.Client, exits *exitNames) (entries []destinationEntry) {
	if len(client.Exits) == 0 || client.Reverse != nil || !destination.Supported(string(inbound.Protocol)) {
		return []destinationEntry{{inbound, client}}
	}
	var settings map[string]any
	d := json.NewDecoder(strings.NewReader(inbound.Settings))
	d.UseNumber()
	if d.Decode(&settings) != nil {
		return nil
	}
	clients, _ := settings["clients"].([]any)
	for _, raw := range clients {
		own, _ := raw.(map[string]any)
		if own["email"] != client.Email {
			continue
		}
		// the same function as the core's, so the credentials cannot differ
		variants := destination.Variants(string(inbound.Protocol), own)
		if len(variants) == 0 {
			return []destinationEntry{{inbound, client}} // cannot have any
		}
		for _, variant := range variants {
			email, _ := variant["email"].(string)
			_, id := destination.Split(email)
			name, ok := exits.get()[id]
			if !ok {
				continue
			}
			// links look the client up by email, which also keys traffic and quota
			variant["email"] = client.Email
			settings["clients"], settings[exitSetting] = []any{variant}, name
			data, err := json.Marshal(settings)
			if err != nil {
				continue
			}
			copied := *inbound
			copied.Id = 0 // keeps it out of the client cache, which is keyed by id
			copied.Settings = string(data)
			parsed, err := (&service.InboundService{}).GetClients(&copied)
			if err != nil || len(parsed) != 1 {
				continue
			}
			entries = append(entries, destinationEntry{&copied, parsed[0]})
		}
		break
	}
	return entries
}

// withExitName puts the exit of a destination entry in front of its name.
func withExitName(inbound *model.Inbound, remark string) string {
	if !strings.Contains(inbound.Settings, `"`+exitSetting+`"`) {
		return remark
	}
	var settings struct {
		Exit string `json:"~exit"`
	}
	_ = json.Unmarshal([]byte(inbound.Settings), &settings)
	switch {
	case settings.Exit == "":
		return remark
	case remark == "":
		return settings.Exit
	}
	return settings.Exit + " · " + remark
}
