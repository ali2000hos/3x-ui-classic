package service

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/util/common"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

const (
	geoEntryLimit = 500
	geoFileLimit  = 200 << 20
)

var geoFileName = regexp.MustCompile(`^[A-Za-z0-9_-]+\.dat$`)

// GeoCategory is one code of a geo file.
type GeoCategory struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
}

// GeoView is what the browser shows: the files, the categories of one file,
// or the first entries of one category.
type GeoView struct {
	Files      []string      `json:"files,omitempty"`
	Categories []GeoCategory `json:"categories,omitempty"`
	Entries    []string      `json:"entries,omitempty"`
	Total      int           `json:"total,omitempty"`
}

// BrowseGeo reads the geo files in the folder Xray loads them from. A file with
// "geoip" in its name holds addresses, any other one domains. query filters the
// entries of a category.
func BrowseGeo(file, code, query string) (*GeoView, error) {
	return browseGeo(config.GetBinFolderPath(), file, code, query)
}

func browseGeo(dir, file, code, query string) (*GeoView, error) {
	if file == "" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		view := &GeoView{}
		for _, entry := range entries {
			if !entry.IsDir() && geoFileName.MatchString(entry.Name()) {
				view.Files = append(view.Files, entry.Name())
			}
		}
		return view, nil
	}
	if !geoFileName.MatchString(file) {
		return nil, common.NewError("not a geo file:", file)
	}
	path := filepath.Join(dir, file)
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > geoFileLimit {
		return nil, common.NewError("geo file too large:", file)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	// code -> its size and its entries, made only when asked for
	type category struct {
		size  int
		entry func(int) string
	}
	categories := map[string]category{}
	if strings.Contains(strings.ToLower(file), "geoip") {
		var list geodata.GeoIPList
		if err := proto.Unmarshal(data, &list); err != nil {
			return nil, err
		}
		for _, e := range list.Entry {
			categories[strings.ToLower(e.Code)] = category{len(e.Cidr), func(i int) string {
				return fmt.Sprintf("%s/%d", net.IP(e.Cidr[i].Ip), e.Cidr[i].Prefix)
			}}
		}
	} else {
		var list geodata.GeoSiteList
		if err := proto.Unmarshal(data, &list); err != nil {
			return nil, err
		}
		prefixes := map[geodata.Domain_Type]string{
			geodata.Domain_Substr: "keyword:", geodata.Domain_Regex: "regexp:",
			geodata.Domain_Domain: "domain:", geodata.Domain_Full: "full:",
		}
		for _, e := range list.Entry {
			categories[strings.ToLower(e.Code)] = category{len(e.Domain), func(i int) string {
				return prefixes[e.Domain[i].Type] + e.Domain[i].Value
			}}
		}
	}

	view := &GeoView{}
	if code == "" {
		for name, c := range categories {
			view.Categories = append(view.Categories, GeoCategory{Code: name, Count: c.size})
		}
		slices.SortFunc(view.Categories, func(a, b GeoCategory) int { return strings.Compare(a.Code, b.Code) })
		return view, nil
	}
	c, ok := categories[strings.ToLower(code)]
	if !ok {
		return nil, common.NewError("no category:", code)
	}
	query = strings.ToLower(query)
	for i := range c.size {
		value := c.entry(i)
		if query != "" && !strings.Contains(strings.ToLower(value), query) {
			continue
		}
		view.Total++
		if len(view.Entries) < geoEntryLimit {
			view.Entries = append(view.Entries, value)
		}
	}
	return view, nil
}
