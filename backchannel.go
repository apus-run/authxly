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
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	form := url.Values{"logout_token": {logoutToken}}.Encode()
	req, err := http.NewRequestWithContext(c, http.MethodPost, targetURI, strings.NewReader(form))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cache-Control", "no-store")
	resp, err := client.Do(req)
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
