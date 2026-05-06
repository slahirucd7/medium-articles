package securityworddetection

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// SecurityWordDetectionPolicy intercepts requests and responses to prevent sensitive data exposure.
// It reads the caller role from request headers, scans the request body for configured security words,
// blocks requests that exceed a detection threshold, and redacts sensitive words from response bodies.
type SecurityWordDetectionPolicy struct{}

var ins = &SecurityWordDetectionPolicy{}

func GetPolicy(
	metadata policy.PolicyMetadata,
	params map[string]interface{},
) (policy.Policy, error) {
	slog.Debug("[Security Word Detection]: GetPolicy called")
	return ins, nil
}

// Mode returns the processing mode for this policy
func (p *SecurityWordDetectionPolicy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeProcess, // Read x-user-role, inject x-security-policy-applied
		RequestBodyMode:    policy.BodyModeBuffer,    // Scan request body for security words
		ResponseHeaderMode: policy.HeaderModeSkip,    // Response headers not needed
		ResponseBodyMode:   policy.BodyModeBuffer,    // Redact security words from response body
	}
}

// OnRequestHeaders reads x-user-role to determine filtering rules and stamps x-security-policy-applied
// on all upstream requests so downstream services know the request was screened.
func (p *SecurityWordDetectionPolicy) OnRequestHeaders(
	_ context.Context,
	ctx *policy.RequestHeaderContext,
	_ map[string]interface{},
) policy.RequestHeaderAction {
	role := ""
	if ctx.Headers.Has("x-user-role") {
		if values := ctx.Headers.Get("x-user-role"); len(values) > 0 {
			role = strings.TrimSpace(values[0])
		}
	}

	slog.Info("[Security Word Detection]: OnRequestHeaders called", "role", role)

	// Store role in shared metadata so subsequent phases can access it
	ctx.Metadata["userRole"] = role

	return policy.UpstreamRequestHeaderModifications{
		HeadersToSet: map[string]string{
			"x-security-policy-applied": "true",
		},
	}
}

// OnRequestBody scans the request body for the configured security word.
// Admin callers bypass scanning. Non-admin requests are blocked when detections exceed the threshold.
func (p *SecurityWordDetectionPolicy) OnRequestBody(
	_ context.Context,
	ctx *policy.RequestContext,
	params map[string]interface{},
) policy.RequestAction {
	securityWord := getStringParam(params, "securityWord")
	if securityWord == "" {
		slog.Warn("[Security Word Detection]: securityWord parameter is missing or empty, skipping detection")
		return policy.UpstreamRequestModifications{
			HeadersToSet: map[string]string{"x-security-detections": "0"},
		}
	}

	// Admin callers bypass request body scanning
	role, _ := ctx.Metadata["userRole"].(string)
	if strings.EqualFold(role, "admin") {
		slog.Info("[Security Word Detection]: Admin role detected, bypassing request body scan")
		return policy.UpstreamRequestModifications{
			HeadersToSet: map[string]string{"x-security-detections": "0"},
		}
	}

	threshold := getIntParam(params, "detectionThreshold", 0)

	count := 0
	if ctx.Body != nil && ctx.Body.Present {
		count = strings.Count(strings.ToLower(string(ctx.Body.Content)), strings.ToLower(securityWord))
		slog.Info("[Security Word Detection]: Request body scan complete",
			"securityWord", securityWord,
			"count", count,
			"bodySize", len(ctx.Body.Content))
	} else {
		slog.Info("[Security Word Detection]: No request body present, count is 0")
	}

	// Block the request when detections exceed the configured threshold
	if count > threshold {
		slog.Warn("[Security Word Detection]: Detection threshold exceeded, blocking request",
			"count", count, "threshold", threshold)
		return policy.ImmediateResponse{
			StatusCode: 400,
			Headers:    map[string]string{"Content-Type": "application/json"},
			Body:       fmt.Appendf(nil, `{"error":"Request blocked: detected %d occurrence(s) of restricted content"}`, count),
		}
	}

	return policy.UpstreamRequestModifications{
		// Body is nil — passthrough the original body unchanged
		HeadersToSet: map[string]string{
			"x-security-detections": fmt.Sprintf("%d", count),
		},
	}
}

// OnResponseBody redacts all occurrences of the security word from the response body (case-insensitive)
// and stamps x-security-scanned and x-response-detections headers on the downstream response.
func (p *SecurityWordDetectionPolicy) OnResponseBody(
	_ context.Context,
	ctx *policy.ResponseContext,
	params map[string]interface{},
) policy.ResponseAction {
	securityWord := getStringParam(params, "securityWord")

	count := 0
	var redactedBody []byte

	if securityWord != "" && ctx.ResponseBody != nil && ctx.ResponseBody.Present {
		bodyStr := string(ctx.ResponseBody.Content)
		count = strings.Count(strings.ToLower(bodyStr), strings.ToLower(securityWord))

		if count > 0 {
			redactedBody = []byte(replaceAllInsensitive(bodyStr, securityWord, "[REDACTED]"))
			slog.Info("[Security Word Detection]: Response body redacted",
				"securityWord", securityWord,
				"count", count)
		}
	}

	return policy.DownstreamResponseModifications{
		Body: redactedBody, // nil when no redaction needed — passthrough original body
		HeadersToSet: map[string]string{
			"x-security-scanned":    "true",
			"x-response-detections": fmt.Sprintf("%d", count),
		},
	}
}

// replaceAllInsensitive replaces every case-insensitive occurrence of old with replacement in s.
func replaceAllInsensitive(s, old, replacement string) string {
	var buf bytes.Buffer
	lower := strings.ToLower(s)
	lowerOld := strings.ToLower(old)
	oldLen := len(lowerOld)

	for {
		idx := strings.Index(lower, lowerOld)
		if idx < 0 {
			buf.WriteString(s)
			break
		}
		buf.WriteString(s[:idx])
		buf.WriteString(replacement)
		s = s[idx+oldLen:]
		lower = lower[idx+oldLen:]
	}
	return buf.String()
}

func getStringParam(params map[string]any, key string) string {
	if v, ok := params[key]; ok {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func getIntParam(params map[string]any, key string, defaultVal int) int {
	if v, ok := params[key]; ok {
		switch n := v.(type) {
		case int:
			return n
		case float64:
			return int(n)
		case int64:
			return int(n)
		}
	}
	return defaultVal
}
