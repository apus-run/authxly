package authxly

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DeliverBackChannelHTTP posts a signed logout_token to an RP's HTTPS
// backchannel_logout_uri per OIDC Back-Channel Logout 1.0 §2.5.
func DeliverBackChannelHTTP(c context.Context, client *http.Client, targetURI, logoutToken string) error {
	if targetURI == "" || logoutToken == "" || !ValidRedirectURI(targetURI, false) {
		return ErrDenied
	}
	// A logout token is for the registered endpoint only. Do not modify
	// a shared host client or allow its redirect policy to forward the POST.
	hc := http.Client{Timeout: 10 * time.Second}
	if client != nil {
		hc = *client
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	form := url.Values{"logout_token": {logoutToken}}.Encode()
	req, err := http.NewRequestWithContext(c, http.MethodPost, targetURI, strings.NewReader(form))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cache-Control", "no-store")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return fmt.Errorf("authxly: back-channel logout rejected with status %d", resp.StatusCode)
}
