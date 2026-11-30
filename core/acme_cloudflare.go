package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

const letsEncryptProdURL = "https://acme-v02.api.letsencrypt.org/directory"

var cfAPIBaseURL = "https://api.cloudflare.com/client/v4"

type cfClient struct {
	token   string
	baseURL string
	http    *http.Client
}

type CFZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cfErrorItem struct {
	Code       int           `json:"code"`
	Message    string        `json:"message"`
	ErrorChain []cfErrorItem `json:"error_chain"`
}

type cfEnvelope struct {
	Success bool            `json:"success"`
	Errors  []cfErrorItem   `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

func sanitizeCFToken(raw string) string {
	s := strings.NewReplacer(
		"\uFEFF", "",
		"\u200B", "",
		"\u00A0", " ",
	).Replace(raw)
	s = strings.TrimSpace(s)
	if len(s) >= 7 && strings.EqualFold(s[:7], "Bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	return s
}

func newCFClient(token string) *cfClient {
	return &cfClient{
		token:   sanitizeCFToken(token),
		baseURL: cfAPIBaseURL,
		http:    &http.Client{Timeout: 20 * time.Second},
	}
}

func formatCFErrors(errs []cfErrorItem, raw []byte) string {
	if len(errs) == 0 {
		s := strings.TrimSpace(string(raw))
		if len(s) > 300 {
			s = s[:300]
		}
		if s == "" {
			return "(无详细错误字段)"
		}
		return s
	}
	parts := make([]string, 0, len(errs))
	for _, e := range errs {
		entry := fmt.Sprintf("[%d] %s", e.Code, e.Message)
		if len(e.ErrorChain) > 0 {
			sub := make([]string, 0, len(e.ErrorChain))
			for _, c := range e.ErrorChain {
				sub = append(sub, fmt.Sprintf("[%d] %s", c.Code, c.Message))
			}
			entry += " (" + strings.Join(sub, " -> ") + ")"
		}
		parts = append(parts, entry)
	}
	return strings.Join(parts, "; ")
}

func (c *cfClient) doJSON(ctx context.Context, method, endpoint string, body any, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+endpoint, r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	var env cfEnvelope
	envErr := json.Unmarshal(raw, &env)
	if resp.StatusCode >= 300 {
		detail := string(raw)
		if envErr == nil {
			detail = formatCFErrors(env.Errors, raw)
		}
		return fmt.Errorf("cloudflare api %s %s failed (HTTP %d): %s", method, endpoint, resp.StatusCode, detail)
	}
	if envErr != nil {
		return fmt.Errorf("cloudflare api %s %s returned non-JSON response: %w (body=%s)", method, endpoint, envErr, string(raw))
	}
	if !env.Success {
		return fmt.Errorf("cloudflare api %s %s returned success=false: %s", method, endpoint, formatCFErrors(env.Errors, raw))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return err
		}
	}
	return nil
}

func (c *cfClient) verifyTokenHint(ctx context.Context) string {
	var res struct {
		Success bool `json:"success"`
		Result  struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/user/tokens/verify", nil, &res); err != nil {
		return fmt.Sprintf("（Token 自检失败：%v；请确认填的是 Cloudflare API Token 而非 Global API Key，且未过期）", err)
	}
	return fmt.Sprintf("（Token 本身有效 status=%s，但缺少 Zone:Zone:Read 权限或 Zone Resources 未覆盖目标域名）", res.Result.Status)
}

// listZones returns all active zones accessible by the Cloudflare API Token.
func (c *cfClient) listZones(ctx context.Context) ([]CFZone, error) {
	var res struct {
		Success bool     `json:"success"`
		Result  []CFZone `json:"result"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/zones?status=active&per_page=50", nil, &res); err != nil {
		if strings.Contains(err.Error(), "cloudflare api ") {
			return nil, fmt.Errorf("%w %s", err, c.verifyTokenHint(ctx))
		}
		return nil, err
	}
	return res.Result, nil
}

// findZoneID walks up domain labels to locate the matching Cloudflare zone.
func (c *cfClient) findZoneID(ctx context.Context, domain string) (string, error) {
	parts := strings.Split(strings.TrimSuffix(strings.TrimSpace(domain), "."), ".")
	var lastErr error
	for i := 0; i < len(parts)-1; i++ {
		candidate := strings.Join(parts[i:], ".")
		var res struct {
			Success bool     `json:"success"`
			Result  []CFZone `json:"result"`
		}
		if err := c.doJSON(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(candidate), nil, &res); err != nil {
			lastErr = err
			continue
		}
		if res.Success && len(res.Result) > 0 {
			return res.Result[0].ID, nil
		}
	}
	if lastErr != nil {
		if strings.Contains(lastErr.Error(), "cloudflare api ") {
			return "", fmt.Errorf("cloudflare zone lookup failed for %s: %w %s", domain, lastErr, c.verifyTokenHint(ctx))
		}
		return "", fmt.Errorf("cloudflare zone lookup failed for %s: %w", domain, lastErr)
	}
	return "", fmt.Errorf("cloudflare zone not found for domain %s %s", domain, c.verifyTokenHint(ctx))
}

// upsertARecord creates or updates a DNS A record (with proxied=false) for DDNS.
func (c *cfClient) upsertARecord(ctx context.Context, domain, targetIP string) (string, error) {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	targetIP = strings.TrimSpace(targetIP)
	if domain == "" {
		return "", errors.New("domain is required")
	}
	parsedIP := net.ParseIP(targetIP)
	if parsedIP == nil || parsedIP.To4() == nil {
		return "", fmt.Errorf("invalid IPv4 address for A record: %q", targetIP)
	}

	zoneID, err := c.findZoneID(ctx, domain)
	if err != nil {
		return "", err
	}

	var listRes struct {
		Success bool `json:"success"`
		Result  []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Content string `json:"content"`
			Proxied bool   `json:"proxied"`
		} `json:"result"`
	}
	query := fmt.Sprintf("/zones/%s/dns_records?type=A&name=%s", zoneID, url.QueryEscape(domain))
	if err := c.doJSON(ctx, http.MethodGet, query, nil, &listRes); err != nil {
		return "", err
	}

	payload := map[string]any{
		"type":    "A",
		"name":    domain,
		"content": targetIP,
		"ttl":     60,
		"proxied": false,
	}

	if len(listRes.Result) > 0 {
		existing := listRes.Result[0]
		if existing.Content == targetIP && !existing.Proxied {
			return "unchanged", nil
		}
		var updRes struct {
			Success bool `json:"success"`
		}
		if err := c.doJSON(ctx, http.MethodPut, "/zones/"+zoneID+"/dns_records/"+existing.ID, payload, &updRes); err != nil {
			return "", err
		}
		if !updRes.Success {
			return "", errors.New("cloudflare failed to update A record")
		}
		return "updated", nil
	}

	var createRes struct {
		Success bool `json:"success"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", payload, &createRes); err != nil {
		return "", err
	}
	if !createRes.Success {
		return "", errors.New("cloudflare failed to create A record")
	}
	return "created", nil
}

func (c *cfClient) createTXTRecord(ctx context.Context, zoneID, name, content string) (string, error) {
	var res struct {
		Success bool `json:"success"`
		Result  struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	payload := map[string]any{
		"type":    "TXT",
		"name":    name,
		"content": content,
		"ttl":     60,
	}
	if err := c.doJSON(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", payload, &res); err != nil {
		return "", err
	}
	if !res.Success || res.Result.ID == "" {
		return "", errors.New("cloudflare failed to create TXT record")
	}
	return res.Result.ID, nil
}

func (c *cfClient) deleteTXTRecord(ctx context.Context, zoneID, recordID string) {
	if zoneID == "" || recordID == "" {
		return
	}
	_ = c.doJSON(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+recordID, nil, nil)
}

func loadOrCreateAccountKey(path string) (*ecdsa.PrivateKey, error) {
	if raw, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(raw)
		if block != nil {
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return key, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0600); err != nil {
		return nil, err
	}
	return key, nil
}

// issueCertWithCloudflare obtains a Let's Encrypt certificate via DNS-01 using Cloudflare API.
func issueCertWithCloudflare(ctx context.Context, domain, email, cfToken, dataDir, certPath, keyPath string) error {
	if domain == "" {
		return errors.New("domain is required for ACME DNS-01")
	}
	if cfToken == "" {
		return errors.New("cloudflare api token is required for ACME DNS-01")
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}

	acctKey, err := loadOrCreateAccountKey(filepath.Join(dataDir, "acme-account.key"))
	if err != nil {
		return fmt.Errorf("account key: %w", err)
	}

	client := &acme.Client{
		Key:          acctKey,
		DirectoryURL: letsEncryptProdURL,
	}

	acct := &acme.Account{}
	if strings.TrimSpace(email) != "" {
		acct.Contact = []string{"mailto:" + strings.TrimSpace(email)}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("acme register: %w", err)
	}

	log.Printf("[acme] creating DNS-01 order for %s", domain)
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return fmt.Errorf("authorize order: %w", err)
	}

	cf := newCFClient(cfToken)
	zoneID, err := cf.findZoneID(ctx, domain)
	if err != nil {
		return err
	}

	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return fmt.Errorf("get authz: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == "dns-01" {
				chal = ch
				break
			}
		}
		if chal == nil {
			return errors.New("no dns-01 challenge offered by Let's Encrypt")
		}

		txtVal, err := client.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			return err
		}
		recordName := "_acme-challenge." + domain
		log.Printf("[acme] creating TXT record %s", recordName)
		recordID, err := cf.createTXTRecord(ctx, zoneID, recordName, txtVal)
		if err != nil {
			return err
		}
		defer cf.deleteTXTRecord(context.Background(), zoneID, recordID)

		log.Printf("[acme] waiting 20s for Cloudflare DNS propagation...")
		select {
		case <-time.After(20 * time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}

		if _, err := client.Accept(ctx, chal); err != nil {
			return fmt.Errorf("accept challenge: %w", err)
		}
		if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
			return fmt.Errorf("wait authz: %w", err)
		}
	}

	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		return fmt.Errorf("wait order: %w", err)
	}

	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}, certKey)
	if err != nil {
		return err
	}

	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return fmt.Errorf("create order cert: %w", err)
	}

	var certPEM bytes.Buffer
	for _, der := range derChain {
		_ = pem.Encode(&certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM.Bytes(), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return err
	}
	log.Printf("[acme] certificate issued and saved for %s", domain)
	return nil
}
