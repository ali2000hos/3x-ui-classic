package coremgr

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// Surfshark publishes these files without login. Service credentials are
// consumed only by the selected OpenVPN endpoint, never by this HTTP request.
const surfsharkArchive = "https://surfshark.com/api/v1/server/configurations"

var surfsharkName = regexp.MustCompile(`^([a-z0-9-]{1,63}\.prod\.surfshark\.com)_(tcp|udp)\.ovpn$`)
var errSurfshark = errors.New("Surfshark OpenVPN catalog unavailable or incompatible")

func surfsharkRelays(ctx context.Context, client *http.Client) (map[string]*zip.File, error) {
	data, err := providerPublicGET(ctx, client, surfsharkArchive, 4<<20)
	if err != nil {
		return nil, errSurfshark
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) > 2048 {
		return nil, errSurfshark
	}
	files := make(map[string]*zip.File)
	for _, f := range z.File {
		if !surfsharkName.MatchString(f.Name) {
			continue
		}
		if files[f.Name] != nil || !f.Mode().IsRegular() || f.UncompressedSize64 == 0 || f.UncompressedSize64 > 128<<10 {
			return nil, errSurfshark
		}
		files[f.Name] = f
	}
	if len(files) == 0 {
		return nil, errSurfshark
	}
	return files, nil
}

func ListSurfsharkRelays(ctx context.Context, client *http.Client) ([]string, error) {
	files, err := surfsharkRelays(ctx, client)
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(files)), nil
}

func ProvisionSurfshark(ctx context.Context, client *http.Client, i Instance, relay string) (Instance, error) {
	if i.Kind != VPN || i.Options["provider"] != "surfshark" || i.Options["method"] != "openvpn" || i.Options["extra"] == "" || i.Options["profile"] != "" || !surfsharkName.MatchString(relay) {
		return Instance{}, errors.New("choose a Surfshark OpenVPN server and provide service credentials")
	}
	if _, err := providerCredentials(i.Options["extra"]); err != nil {
		return Instance{}, err
	}
	files, err := surfsharkRelays(ctx, client)
	if err != nil {
		return Instance{}, err
	}
	profile, err := surfsharkProfile(files[relay], i.Options["extra"])
	if err != nil {
		return Instance{}, err
	}
	i.Options = maps.Clone(i.Options)
	i.Options["profile"] = profile
	return i, nil
}

func surfsharkProfile(f *zip.File, credentials string) (string, error) {
	if f == nil {
		return "", errSurfshark
	}
	r, err := f.Open()
	if err != nil {
		return "", errSurfshark
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, (128<<10)+1))
	if err != nil || len(data) > 128<<10 {
		return "", errSurfshark
	}
	// fast-io is a userspace performance hint. Keep all other directives
	// subject to the same parser and AEAD policy as an uploaded profile.
	raw := strings.ReplaceAll(string(data), "\r\n", "\n")
	raw = strings.Replace(raw, "\nfast-io\n", "\n", 1)
	ep, err := providerEndpoint("openvpn", raw, credentials)
	if err != nil {
		return "", err
	}
	match := surfsharkName.FindStringSubmatch(f.Name)
	if len(match) != 3 || ep["server"] != match[1] || ep["network"] != match[2] || ep["username"] == nil {
		return "", errSurfshark
	}
	return raw, nil
}
