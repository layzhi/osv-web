package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	// DefaultOSVAPIURL is the default OSV API base URL.
	DefaultOSVAPIURL = "https://api.osv.dev"
)

// OSVClient provides access to the OSV REST API.
type OSVClient interface {
	// QueryVulnerability queries for vulnerabilities affecting a package.
	QueryVulnerability(ctx context.Context, query *OSVQuery) (*OSVVulnerabilityList, error)
	// QueryBatch queries for vulnerabilities for multiple packages.
	QueryBatch(ctx context.Context, queries []*OSVQuery) (*OSVBatchVulnerabilityList, error)
	// GetVulnByID retrieves a vulnerability by its ID.
	GetVulnByID(ctx context.Context, id string) (*Vulnerability, error)
}

// OSVQuery represents a query to the OSV API.
type OSVQuery struct {
	Commit    string         `json:"commit,omitempty"`
	Version   string         `json:"version,omitempty"`
	Package   *OSVPackage    `json:"package,omitempty"`
	PageToken string         `json:"page_token,omitempty"`
}

// OSVPackage represents a package in an OSV query.
type OSVPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
	Purl      string `json:"purl,omitempty"`
}

// OSVVulnerabilityList is the response from the query endpoint.
type OSVVulnerabilityList struct {
	Vulns         []Vulnerability `json:"vulns,omitempty"`
	NextPageToken string          `json:"next_page_token,omitempty"`
}

// OSVBatchQuery is a batch query request.
type OSVBatchQuery struct {
	Queries []*OSVQuery `json:"queries"`
}

// OSVBatchVulnerabilityList is the response from the batch query endpoint.
type OSVBatchVulnerabilityList struct {
	Results []OSVVulnerabilityList `json:"results"`
}

// osvClient implements OSVClient.
type osvClient struct {
	httpClient *http.Client
	baseURL    string
}

// OSVClientConfig contains configuration for the OSV client.
type OSVClientConfig struct {
	// BaseURL is the OSV API base URL.
	BaseURL string
	// Timeout is the HTTP request timeout.
	Timeout time.Duration
}

// DefaultOSVClientConfig returns the default configuration.
func DefaultOSVClientConfig() OSVClientConfig {
	return OSVClientConfig{
		BaseURL: DefaultOSVAPIURL,
		Timeout: 30 * time.Second,
	}
}

// NewOSVClient creates a new OSV API client.
func NewOSVClient(cfg OSVClientConfig) OSVClient {
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultOSVAPIURL
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}

	return &osvClient{
		httpClient: &http.Client{
			Timeout: cfg.Timeout,
		},
		baseURL: cfg.BaseURL,
	}
}

// QueryVulnerability queries for vulnerabilities affecting a package.
func (c *osvClient) QueryVulnerability(ctx context.Context, query *OSVQuery) (*OSVVulnerabilityList, error) {
	body, err := json.Marshal(query)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal query: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/query", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("OSV API error (status %d): %s", resp.StatusCode, string(respBody))
	}

	var result OSVVulnerabilityList
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}

// QueryBatch queries for vulnerabilities for multiple packages.
func (c *osvClient) QueryBatch(ctx context.Context, queries []*OSVQuery) (*OSVBatchVulnerabilityList, error) {
	batchQuery := OSVBatchQuery{Queries: queries}
	body, err := json.Marshal(batchQuery)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal batch query: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/querybatch", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("OSV API error (status %d): %s", resp.StatusCode, string(respBody))
	}

	var result OSVBatchVulnerabilityList
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}

// GetVulnByID retrieves a vulnerability by its ID.
func (c *osvClient) GetVulnByID(ctx context.Context, id string) (*Vulnerability, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/vulns/"+id, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("vulnerability not found: %s", id)
	}

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("OSV API error (status %d): %s", resp.StatusCode, string(respBody))
	}

	var result Vulnerability
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}
