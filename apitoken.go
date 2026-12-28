package main

import (
	"fmt"
	"time"

	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// apiTokenCommand is what the "setting" flags ask to do with the API tokens.
type apiTokenCommand struct {
	create, name, enable, disable string
	rotate, scope                 string
	days                          int
	revoke, list                  bool
}

func apiTokens(cmd apiTokenCommand) {
	s := &service.SettingService{}
	report := func(err error, done string) {
		if err != nil {
			fmt.Println("API token:", err)
		} else {
			fmt.Println(done)
		}
	}
	const shownOnce = "API token, shown only now; send it as \"Authorization: Bearer <token>\": "
	switch {
	case cmd.revoke && cmd.name != "":
		report(s.RevokeNamedAPIToken(cmd.name), "API token removed: "+cmd.name)
	case cmd.revoke:
		report(s.RevokeAPIToken(), "API token removed")
	}
	if cmd.create != "" {
		if cmd.name == "" {
			token, err := s.NewAPIToken(cmd.create, cmd.days)
			report(err, shownOnce+token)
		} else {
			token, err := s.NewNamedAPIToken(cmd.name, cmd.create, cmd.days)
			report(err, shownOnce+token)
		}
	}
	if cmd.enable != "" {
		report(s.SetAPITokenEnabled(cmd.enable, true), "API token on: "+cmd.enable)
	}
	if cmd.disable != "" {
		report(s.SetAPITokenEnabled(cmd.disable, false), "API token off: "+cmd.disable)
	}
	if cmd.rotate != "" {
		token, err := s.RotateNamedAPIToken(cmd.rotate)
		report(err, shownOnce+token)
	}
	if cmd.scope != "" {
		report(s.SetAPITokenScope(cmd.name, cmd.scope), "API token "+cmd.name+" now has scope "+cmd.scope)
	}
	if cmd.list {
		tokens, err := s.NamedAPITokens()
		if err != nil {
			fmt.Println("API token:", err)
		}
		for _, t := range tokens {
			state, expires := "on", "never"
			if t.Disabled {
				state = "off"
			}
			if t.Expires != 0 {
				expires = time.Unix(t.Expires, 0).Format(time.DateOnly)
			}
			fmt.Printf("%s\t%s\t%s\texpires %s\n", t.Name, t.Scope, state, expires)
		}
	}
}
