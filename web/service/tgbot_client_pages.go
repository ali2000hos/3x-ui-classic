// Customer pages of the bot: setup guides, one config picked from a list, and
// the expiry and remaining traffic shown above the links.
package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/common"

	"github.com/mymmrac/telego"
	tu "github.com/mymmrac/telego/telegoutil"
	"github.com/skip2/go-qrcode"
)

// the message and button keys come from this table, so button data can never
// reach the localizer
var guidePlatforms = []struct{ tag, button, message string }{
	{"ios", "tgbot.buttons.guideIos", "tgbot.messages.guideIos"},
	{"android", "tgbot.buttons.guideAndroid", "tgbot.messages.guideAndroid"},
	{"windows", "tgbot.buttons.guideWindows", "tgbot.messages.guideWindows"},
	{"macos", "tgbot.buttons.guideMacos", "tgbot.messages.guideMacos"},
	{"linux", "tgbot.buttons.guideLinux", "tgbot.messages.guideLinux"},
}

// guideMessage returns the message key behind a "guide_<platform>" button.
func guideMessage(data string) (string, bool) {
	tag, ok := strings.CutPrefix(data, "guide_")
	for _, platform := range guidePlatforms {
		if ok && platform.tag == tag {
			return platform.message, true
		}
	}
	return "", false
}

// splitEmailIndex reads "<email> <index>"; the index is cut from the end, so an
// email holding a space still names the right client.
func splitEmailIndex(arg string) (string, int, bool) {
	cut := strings.LastIndex(arg, " ")
	if cut <= 0 {
		return "", 0, false
	}
	index, err := strconv.Atoi(arg[cut+1:])
	if err != nil || index < 0 {
		return "", 0, false
	}
	return arg[:cut], index, true
}

func (t *Tgbot) sendGuide(chatID int64, messageKey string) {
	var buttons []telego.InlineKeyboardButton
	for _, platform := range guidePlatforms {
		buttons = append(buttons, tu.InlineKeyboardButton(t.I18nBot(platform.button)).WithCallbackData("guide_"+platform.tag))
	}
	rows := append(tu.InlineKeyboardCols(2, buttons...), tu.InlineKeyboardRow(
		tu.InlineKeyboardButton(t.I18nBot("pages.settings.subSettings")).WithCallbackData("client_sub_links")))
	t.SendMsgToTgbot(chatID, t.I18nBot(messageKey), tu.InlineKeyboard(rows...))
}

// clientScreen serves the callbacks of the customer pages. The caller has
// already checked that the sender may use this data.
func (t *Tgbot) clientScreen(chatID int64, data string) bool {
	if data == "client_guide" {
		t.sendGuide(chatID, "tgbot.messages.guideChoose")
		return true
	}
	if key, ok := guideMessage(data); ok {
		t.sendGuide(chatID, key)
		return true
	}
	action, arg, ok := strings.Cut(data, " ")
	if !ok {
		return false
	}
	switch action {
	case "client_one_link":
		t.sendLinkPicker(chatID, arg)
		return true
	case "link_one":
		if email, index, ok := splitEmailIndex(arg); ok {
			t.sendOneLink(chatID, email, index)
		}
		return true
	}
	return false
}

// fetchSubLinks reads the client's share links from its subscription URL.
func (t *Tgbot) fetchSubLinks(email string) ([]string, error) {
	subURL, _, err := t.buildSubscriptionURLs(email)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
	if err != nil {
		return nil, err
	}
	// plain text, or the controller answers with the HTML page
	req.Header.Set("Accept", "text/plain, */*;q=0.1")
	resp, err := optimizedHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, common.NewError("subscription answered", resp.Status)
	}
	// the bot is not a registered device: what it was given is only the refusal
	if resp.Header.Get("X-Hwid-Active") != "" && resp.Header.Get("X-Hwid-Allowed") == "" {
		return nil, errors.New(t.I18nBot("pages.clientExtras.deviceLimited"))
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if encoded, _ := t.settingService.GetSubEncrypt(); encoded {
		if decoded, err := base64.StdEncoding.DecodeString(string(body)); err == nil {
			body = decoded
		}
	}
	var links []string
	for line := range strings.SplitSeq(string(body), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			links = append(links, line)
		}
	}
	return links, nil
}

// linkLabel is the name a client app will show for the link.
func linkLabel(link string, index int) string {
	name := ""
	scheme, rest, _ := strings.Cut(link, "://")
	if scheme == "vmess" { // the remark is inside the base64 JSON
		var config struct{ Ps string }
		if data, err := base64.StdEncoding.DecodeString(rest); err == nil && json.Unmarshal(data, &config) == nil {
			name = config.Ps
		}
	} else if _, fragment, ok := strings.Cut(rest, "#"); ok {
		name = fragment
		if decoded, err := url.PathUnescape(fragment); err == nil {
			name = decoded
		}
	}
	if name = strings.TrimSpace(name); name == "" {
		name = strings.ToUpper(scheme)
	}
	return strconv.Itoa(index+1) + ". " + name
}

// clientHeader says which config a page shows and how much of it is left.
func (t *Tgbot) clientHeader(email string) string {
	traffic, err := t.inboundService.GetClientTrafficByEmail(email)
	if err != nil || traffic == nil {
		return ""
	}
	// a config without quota or expiry reads as unlimited, not as used up
	remaining, expiry := t.I18nBot("unlimited"), t.I18nBot("unlimited")
	if traffic.Total > 0 {
		remaining = common.FormatTraffic(max(0, traffic.Total-traffic.Up-traffic.Down))
	}
	if traffic.ExpiryTime > 0 {
		expiry = time.UnixMilli(traffic.ExpiryTime).Format("2006-01-02")
	} else if traffic.ExpiryTime < 0 { // counts from the first use
		expiry = strconv.FormatInt(traffic.ExpiryTime/-86400000, 10) + " " + t.I18nBot("tgbot.days")
	}
	return t.I18nBot("tgbot.messages.clientHeader",
		"Email=="+html.EscapeString(email), "Expiry=="+expiry, "Remaining=="+remaining) + "\r\n\r\n"
}

// sendLinkPicker asks which config to show, instead of all of them at once.
func (t *Tgbot) sendLinkPicker(chatID int64, email string) {
	links, err := t.fetchSubLinks(email)
	if err != nil {
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.answers.errorOperation"))
		return
	}
	switch len(links) {
	case 0:
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.noResult"))
	case 1:
		t.sendOneLink(chatID, email, 0)
	default:
		var rows [][]telego.InlineKeyboardButton
		for i, link := range links[:min(len(links), 50)] {
			rows = append(rows, tu.InlineKeyboardRow(tu.InlineKeyboardButton(linkLabel(link, i)).
				WithCallbackData(t.encodeQuery("link_one "+email+" "+strconv.Itoa(i)))))
		}
		t.SendMsgToTgbot(chatID, t.clientHeader(email)+t.I18nBot("tgbot.messages.chooseOneConfig"), tu.InlineKeyboard(rows...))
	}
}

// sendOneLink shows one config with its QR code. The list is read again, so a
// stale button cannot show a config that is gone.
func (t *Tgbot) sendOneLink(chatID int64, email string, index int) {
	links, err := t.fetchSubLinks(email)
	if err != nil || index >= len(links) {
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.noResult"))
		return
	}
	link := links[index]
	t.SendMsgToTgbot(chatID, t.clientHeader(email)+html.EscapeString(linkLabel(link, index))+
		":\r\n<code>"+html.EscapeString(link)+"</code>")
	if png, err := qrcode.Encode(link, qrcode.Medium, 320); err == nil {
		_, _ = bot.SendDocument(context.Background(), inAdminTopic(tu.Document(tu.ID(chatID), tu.FileFromBytes(png, "config.png"))))
	}
}
