// Package warp enrolls a Cloudflare WARP device as a MASQUE identity.
package warp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	api                   = "https://api.cloudflareclient.com/v0a4471"
	DefaultFallbackRegURL = "https://usque-register-server.pages.dev/0906?raw=true"
)

var (
	cfHdrs    = map[string]string{"User-Agent": "WARP for Android", "CF-Client-Version": "a-6.35-4471", "Content-Type": "application/json; charset=UTF-8"}
	fbHdrs    = map[string]string{"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Accept": "*/*", "Origin": "https://m2c.pages.dev", "Referer": "https://m2c.pages.dev/"}
	pemHeader = regexp.MustCompile(`-----BEGIN [^-]+-----|-----END [^-]+-----`)
)

type Identity struct{ PrivateKey, PublicKey, IP, IPv6 string }
type StatusError struct {
	Code   int
	Reason string
}

func (e *StatusError) Error() string    { return e.Reason }
func TOSTimestamp(now time.Time) string { return now.UTC().Format("2006-01-02T15:04:05.000-07:00") }
func Register(ctx context.Context, name string) (Identity, error) {
	return RegisterWithClient(ctx, http.DefaultClient, name)
}
func RegisterWithClient(ctx context.Context, client *http.Client, name string) (Identity, error) {
	var wg [32]byte
	var serial [8]byte
	if _, err := rand.Read(wg[:]); err != nil {
		return Identity{}, err
	}
	if _, err := rand.Read(serial[:]); err != nil {
		return Identity{}, err
	}
	var acc struct {
		ID, Token string
		Config    *struct {
			Peers []struct {
				PublicKey string `json:"public_key"`
			}
			Interface struct{ Addresses struct{ V4, V6 string } }
		}
	}
	if err := cf(ctx, client, http.MethodPost, "/reg", "", map[string]string{
		"key": base64.StdEncoding.EncodeToString(wg[:]), "install_id": "", "fcm_token": "",
		"tos": TOSTimestamp(time.Now()), "model": "PC", "serial_number": hex.EncodeToString(serial[:]),
		"os_version": "", "key_type": "curve25519", "tunnel_type": "wireguard", "locale": "en_US",
	}, &acc); err != nil {
		return Identity{}, err
	}
	if acc.ID == "" || acc.Token == "" {
		return Identity{}, fmt.Errorf("registration returned no device token")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return Identity{}, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return Identity{}, err
	}
	if err := cf(ctx, client, http.MethodPatch, "/reg/"+acc.ID, acc.Token, map[string]string{
		"key": base64.StdEncoding.EncodeToString(spki), "key_type": "secp256r1", "tunnel_type": "masque", "name": name,
	}, &acc); err != nil {
		return Identity{}, err
	}
	if acc.Config == nil || len(acc.Config.Peers) == 0 || acc.Config.Peers[0].PublicKey == "" {
		return Identity{}, fmt.Errorf("enrollment returned no MASQUE peer")
	}
	return buildIdentity(base64.StdEncoding.EncodeToString(sec1), acc.Config.Peers[0].PublicKey,
		acc.Config.Interface.Addresses.V4, acc.Config.Interface.Addresses.V6)
}
func cf(ctx context.Context, client *http.Client, method, path, token string, body, dst any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	status, code, msg, err := doJSON(ctx, client, method, api+path, token, cfHdrs, raw, dst)
	if err == nil && code/100 != 2 {
		return &StatusError{Code: code, Reason: fmt.Sprintf("cloudflare %s: %s", status, msg)}
	}
	return err
}
func RegisterFallback(ctx context.Context, url, name string) (Identity, error) {
	return RegisterFallbackWithClient(ctx, http.DefaultClient, url, name)
}
func RegisterFallbackWithClient(ctx context.Context, client *http.Client, url, _ string) (Identity, error) {
	var fr struct {
		Success bool
		Message string
		Content struct {
			PrivateKey     string `json:"private_key"`
			EndpointPubKey string `json:"endpoint_pub_key"`
			IPv4, IPv6     string
		}
	}
	status, code, msg, err := doJSON(ctx, client, http.MethodGet, url, "", fbHdrs, nil, &fr)
	if err != nil {
		return Identity{}, err
	}
	if code/100 != 2 {
		return Identity{}, fmt.Errorf("fallback register %s: %s", status, msg)
	}
	if !fr.Success {
		if fr.Message != "" {
			msg = fr.Message
		}
		return Identity{}, fmt.Errorf("fallback register: %s", msg)
	}
	if fr.Content.PrivateKey == "" {
		return Identity{}, fmt.Errorf("fallback register: no private key")
	}
	if der, err := base64.StdEncoding.DecodeString(fr.Content.PrivateKey); err != nil {
		return Identity{}, fmt.Errorf("fallback private key: %w", err)
	} else if _, err = x509.ParseECPrivateKey(der); err != nil {
		return Identity{}, fmt.Errorf("fallback private key: %w", err)
	}
	return buildIdentity(fr.Content.PrivateKey, fr.Content.EndpointPubKey, fr.Content.IPv4, fr.Content.IPv6)
}
func buildIdentity(priv, pubPEM, v4, v6 string) (Identity, error) {
	ip, err := hostOnly(v4)
	if err != nil {
		return Identity{}, fmt.Errorf("ipv4: %w", err)
	}
	ip6, err := hostOnly(v6)
	if err != nil {
		return Identity{}, fmt.Errorf("ipv6: %w", err)
	}
	pub, err := pemBody(pubPEM)
	if err != nil {
		return Identity{}, err
	}
	return Identity{PrivateKey: priv, PublicKey: pub, IP: ip, IPv6: ip6}, nil
}
func doJSON(ctx context.Context, client *http.Client, method, url, bearer string, hdrs map[string]string, body []byte, dst any) (string, int, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, r)
	if err != nil {
		return "", 0, "", err
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := client.Do(req)
	if err != nil {
		return "", 0, "", err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", 0, "", err
	}
	msg := strings.TrimSpace(string(raw))
	if len(msg) > 180 {
		msg = msg[:180]
	}
	if msg == "" {
		msg = "empty response"
	}
	if res.StatusCode/100 == 2 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return "", 0, "", fmt.Errorf("response %s: %w", res.Status, err)
		}
		return res.Status, res.StatusCode, msg, nil
	}
	var errResp struct {
		Message string
		Errors  []struct{ Message string }
	}
	if json.Unmarshal(raw, &errResp) == nil {
		if len(errResp.Errors) > 0 && errResp.Errors[0].Message != "" {
			msg = errResp.Errors[0].Message
		} else if errResp.Message != "" {
			msg = errResp.Message
		}
	}
	return res.Status, res.StatusCode, msg, nil
}
func pemBody(s string) (string, error) {
	if s = strings.Join(strings.Fields(pemHeader.ReplaceAllString(s, "")), ""); s == "" {
		return "", fmt.Errorf("empty endpoint public key")
	}
	if _, err := base64.StdEncoding.DecodeString(s); err != nil {
		return "", fmt.Errorf("endpoint public key: %w", err)
	}
	return s, nil
}
func hostOnly(s string) (string, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().String(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", fmt.Errorf("invalid address %q", s)
	}
	return a.String(), nil
}
