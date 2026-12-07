package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	m "goprune/internal/models"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type OSVClient struct {
	baseURL    string
	httpClient *http.Client
}

func NewOSVClient() *OSVClient {
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   1,
	}
	return &OSVClient{
		baseURL: "https://api.osv.dev/v1",
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
		},
	}
}

func transformIntoOSVJsonPayload(dependencies []m.Dependency) m.OSVBatchRequest {
	var osvQuery []m.OSVQuery
	for _, dependency := range dependencies {
		osvQuery = append(osvQuery, m.OSVQuery{
			Package: m.OSVPackage{
				Ecosystem: "Maven",
				Name:      strings.Join([]string{dependency.GroupID, dependency.ArtifactID}, ":"),
			},
			Version: dependency.Version,
		})
	}
	payload := m.OSVBatchRequest{
		Queries: osvQuery,
	}
	return payload
}

func (c *OSVClient) queryBatch(ctx context.Context, payload m.OSVBatchRequest) (*m.OSVBatchResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("Marshal batch request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/querybatch", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("Create bach request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "goprune-sca/0.1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Execute batch request %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("OSV querybatch status %d: %s", resp.StatusCode, string(snippet))
	}

	respBodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return nil, fmt.Errorf("Read batch response: %w", err)
	}
	var batchResp m.OSVBatchResponse
	if err := json.Unmarshal(respBodyBytes, &batchResp); err != nil {
		return nil, fmt.Errorf("Unmarshal batch response: %w", err)
	}
	return &batchResp, nil
}

func (c *OSVClient) getVulnDetail(ctx context.Context, id string) (m.OSVVulnDetail, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/vulns/"+id, nil)
	if err != nil {
		return m.OSVVulnDetail{}, fmt.Errorf("Create detail request for %s: %w", id, err)
	}
	req.Header.Set("User-Agent", "goprune-sca/0.1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return m.OSVVulnDetail{}, fmt.Errorf("Execute detail request for %s: %w", id, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return m.OSVVulnDetail{}, fmt.Errorf("OSV vuln %s status %d: %s", id, resp.StatusCode, string(snippet))
	}

	respBodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return m.OSVVulnDetail{}, fmt.Errorf("Read vuln detail: %w", err)
	}
	var detail m.OSVVulnDetail
	if err := json.Unmarshal(respBodyBytes, &detail); err != nil {
		return m.OSVVulnDetail{}, fmt.Errorf("Decode detail for %s: %w", id, err)
	}
	return detail, nil
}

func createVulnCache(batchResp m.OSVBatchResponse) map[string]m.OSVVulnDetail {
	vulnCache := make(map[string]m.OSVVulnDetail)
	for _, res := range batchResp.Results {
		for _, v := range res.Vulns {
			vulnCache[v.ID] = m.OSVVulnDetail{}
		}
	}
	return vulnCache
}

func extractFixedVersions(detail m.OSVVulnDetail, pkgName string) (fixes []string) {
	for _, aff := range detail.Affected {
		if aff.Package.Ecosystem == "Maven" && aff.Package.Name == pkgName {
			for _, r := range aff.Ranges {
				for _, ev := range r.Events {
					if ev.Fixed != "" {
						fixes = append(fixes, ev.Fixed)
					}
				}
			}
		}
	}
	if len(fixes) == 0 {
		fixes = []string{"No fix version listed"}
	}
	return fixes
}

func scan(ctx context.Context, payload m.OSVBatchRequest, uniqueDependencies []m.Dependency) (findings []m.Finding, err error) {
	client := NewOSVClient()
	batchResp, err := client.queryBatch(ctx, payload)
	if err != nil {
		return nil, err
	}

	vulnCache := createVulnCache(*batchResp)

	for id := range vulnCache {
		vulnDetail, err := client.getVulnDetail(ctx, id)
		if err != nil {
			return nil, err
		}
		vulnCache[id] = vulnDetail
	}

	for i, res := range batchResp.Results {
		if len(res.Vulns) == 0 {
			continue
		}
		dep := uniqueDependencies[i]
		pkgName := strings.Join([]string{dep.GroupID, dep.ArtifactID}, ":")
		for _, v := range res.Vulns {
			detail := vulnCache[v.ID]
			if detail.Withdrawn != "" {
				continue
			}
			summary := detail.Summary
			if summary == "" {
				summary = detail.Details
			}
			fixes := extractFixedVersions(detail, pkgName)
			findings = append(findings, m.Finding{
				VulnID:       v.ID,
				Aliases:      detail.Aliases,
				Summary:      summary,
				FixedVersion: fixes,
				Dependency:   dep,
				Reachability: "",
				MatchedCoord: "",
			})
		}
	}
	return findings, nil
}

func OSVScan(ctx context.Context, uniqueDependencies []m.Dependency) ([]m.Finding, error) {
	payload := transformIntoOSVJsonPayload(uniqueDependencies)
	findings, err := scan(ctx, payload, uniqueDependencies)
	if errors.Is(err, os.ErrExist) {
		fmt.Fprintln(os.Stderr, "Error:", err)
	}
	return findings, err
}
