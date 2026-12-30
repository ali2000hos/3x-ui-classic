package coremgr

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSurfLogin(t *testing.T) {
	for _, tc := range []struct {
		name string
		otp  bool
		fail string
	}{
		{"browser", false, ""}, {"second factor", true, ""},
		{"cancel", true, "cancel"}, {"expired code", false, "expired"},
		{"invalid code", false, "code"}, {"invalid OTP", true, "otp"},
		{"rejected OTP", true, "refused"}, {"rate limited", false, "rate"},
		{"missing service credentials", false, "plan"}, {"malformed credential", false, "credential"},
		{"sign-out rejected", false, "logout"}, {"account request canceled", false, "disconnect"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hash, token, service := rand.Text(), rand.Text(), rand.Text()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var remote, account, logout, activate int
			client := &http.Client{Transport: transferStub(func(req *http.Request) (*http.Response, error) {
				if req.URL.Scheme != "https" || req.URL.Host != "api.surfshark.com" || req.URL.RawQuery != "" ||
					req.URL.User != nil || req.Header.Get("Cookie") != "" {
					t.Fatal("invalid destination")
				}
				auth := req.Header.Get("Authorization")
				if req.URL.Path == "/v1/auth/remote" || req.URL.Path == "/v1/account/authorization/create" {
					if auth != "" {
						t.Fatal("premature authorization")
					}
				} else if auth != "Bearer "+token {
					t.Fatal("unexpected session")
				}
				var body map[string]string
				if req.Body != nil && req.Body != http.NoBody && json.NewDecoder(req.Body).Decode(&body) != nil {
					t.Fatal("bad request body")
				}
				status, text := 200, ""
				switch req.Method + " " + req.URL.Path {
				case "POST /v1/account/authorization/create":
					code := "aB1234"
					if tc.fail == "code" {
						code = "aB1234&redirect=other"
					}
					status, text = 201, fmt.Sprintf(`{"code":%q,"hash":%q,"expiresAfter":300}`, code, hash)
				case "POST /v1/auth/remote":
					if body["hash"] != hash || len(body) != 1 {
						t.Fatal("incorrect device challenge")
					}
					remote++
					switch {
					case tc.fail == "rate":
						status, text = 429, token
					case remote == 1:
						status = 404
					default:
						text = fmt.Sprintf(`{"token":%q}`, token)
						if tc.otp {
							status = 423
						}
					}
				case "POST /v1/auth/activate":
					activate++
					if body["otp"] != "001234" || len(body) != 1 {
						t.Fatal("invalid second-factor request")
					}
					status = 204
					if tc.fail == "refused" {
						status, text = 401, token
					}
				case "GET /v1/account/users/me":
					account++
					if tc.otp && activate != 1 {
						t.Fatal("read account before second factor")
					}
					text = fmt.Sprintf(`{"email":"unused@example.invalid","serviceCredentials":{"username":"fixture","password":%q}}`, service)
					switch tc.fail {
					case "plan":
						text = "{}"
					case "credential":
						text = strings.Replace(text, "fixture", `fixture\ninvalid`, 1)
					case "disconnect":
						cancel()
						return nil, ctx.Err()
					}
				case "POST /v1/auth/logout":
					logout++
					if req.Context().Err() != nil {
						t.Fatal("cleanup depended on browser context")
					}
					status = 204
					if tc.fail == "logout" {
						status = 503
					}
				default:
					t.Fatal("unexpected method or API path")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(text))}, nil
			})}
			f := &providerFlow{}
			run := func(answer, step string) {
				t.Helper()
				link, err := surfLogin(ctx, client, f, answer)
				if step == "error" {
					if err == nil || link != "" || strings.Contains(err.Error(), token) || f.profile != "" {
						t.Fatal("failure did not protect login")
					}
					return
				}
				if err != nil || f.step != step {
					t.Fatal("unexpected sign-in state", err)
				}
				if step == "approve" && link != "https://surfshark.com/login-code?login-code=aB1234" || step != "approve" && link != "" {
					t.Fatal("invalid sign-in link")
				}
			}
			if tc.fail == "code" {
				run("", "error")
				return
			}
			run("", "approve")
			if tc.fail == "expired" {
				f.expires = time.Now().Add(-time.Second)
				run("confirmed", "error")
				if remote != 0 {
					t.Fatal("expired challenge sent")
				}
				return
			}
			run("", "error")
			if remote != 0 {
				t.Fatal("approval checked without confirmation")
			}
			if tc.fail == "rate" {
				run("confirmed", "error")
				if remote != 1 {
					t.Fatal("retried a rate-limited login")
				}
				return
			}
			run("confirmed", "approve")
			answer := "confirmed"
			if tc.otp {
				run(answer, "need_totp")
				answer = "001234"
			}
			switch tc.fail {
			case "cancel":
			case "otp":
				run("123", "error")
			case "":
				run(answer, "done")
				creds, err := providerCredentials(f.profile)
				if err != nil || creds.Username != "fixture" || creds.Password != service || strings.Contains(f.profile, "@") {
					t.Fatal("wrong stored connection fields")
				}
			default:
				run(answer, "error")
			}
			if f.stop != nil {
				f.stop()
				f.stop()
			}
			if logout != 1 || f.challenge != "" || f.url != "" {
				t.Fatal("session cleanup")
			}
			if (tc.fail == "cancel" || tc.fail == "otp" || tc.fail == "refused") && account != 0 {
				t.Fatal("early account fetch")
			}
			if tc.fail == "otp" && activate != 0 {
				t.Fatal("sent invalid OTP")
			}
		})
	}
}
