package gitlab

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

func optionBool(s map[string]any, k string) bool     { v, _ := s[k].(bool); return v }
func optionString(s map[string]any, k string) string { v, _ := s[k].(string); return v }

type variableRule struct {
	Type          string   `json:"type"`
	Required      bool     `json:"required"`
	AllowedValues []string `json:"allowed_values,omitempty"`
}
type documentRule struct {
	Document  string                  `json:"document"`
	Variables map[string]variableRule `json:"variables"`
}

// Document normalization is deliberately conservative: line endings and outer
// whitespace are insignificant, but internal bytes remain exact. This avoids
// accepting a different token sequence through a permissive string normalizer.
func normalizeDocument(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
}

func parseDocuments(raw string) ([]documentRule, error) {
	if raw == "" {
		return nil, nil
	}
	var docs []documentRule
	if err := strictJSON([]byte(raw), &docs); err != nil {
		return nil, fmt.Errorf("invalid graphql_documents: %w", err)
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("graphql_documents must contain a document")
	}
	seen := map[string]bool{}
	for _, d := range docs {
		q := normalizeDocument(d.Document)
		if !singleQuery(q) || seen[q] || len(q) > 16384 {
			return nil, fmt.Errorf("graphql_documents must contain distinct single queries")
		}
		seen[q] = true
		for _, r := range d.Variables {
			if r.Type != "ID" && r.Type != "String" && r.Type != "SHA" {
				return nil, fmt.Errorf("unsupported GraphQL variable type")
			}
		}
	}
	return docs, nil
}

func singleQuery(q string) bool {
	if !strings.HasPrefix(q, "query(") && !strings.HasPrefix(q, "query ") && !strings.HasPrefix(q, "query{") {
		return false
	}
	depth, roots, end := 0, 0, -1
	quoted, escaped := false, false
	for i, c := range q {
		if escaped {
			escaped = false
			continue
		}
		if quoted {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		if c == '"' {
			quoted = true
			continue
		}
		if c == '#' {
			return false
		}
		if c == '{' {
			if depth == 0 {
				roots++
			}
			depth++
		}
		if c == '}' {
			depth--
			if depth < 0 {
				return false
			}
			if depth == 0 {
				end = i
			}
		}
	}
	return !quoted && depth == 0 && roots == 1 && end >= 0 && strings.TrimSpace(q[end+1:]) == ""
}

func strictJSON(data []byte, out any) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("JSON must be UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := rejectDuplicates(dec); err != nil {
		return err
	}
	var rest any
	if err := dec.Decode(&rest); err != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	return nil
}

func rejectDuplicates(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok || seen[key] {
				return fmt.Errorf("duplicate or invalid JSON key")
			}
			seen[key] = true
			if err := rejectDuplicates(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := rejectDuplicates(dec); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("invalid JSON delimiter")
	}
	_, err = dec.Token()
	return err
}

func refuseRequest(r *http.Request, _ string, state map[string]any) (int, error) {
	if optionBool(state, "preserve_escaped_path") {
		if err := checkEscapedRoute(r); err != nil {
			return http.StatusBadRequest, err
		}
	}
	if raw := optionString(state, "graphql_documents"); raw != "" {
		path, ok := httpproxy.PathAfterGateway(r.URL.Path)
		if ok && strings.HasPrefix(path, "/api/graphql") {
			if path != "/api/graphql" {
				return http.StatusBadRequest, fmt.Errorf("invalid GraphQL path")
			}
			if err := checkGraphQL(r, raw); err != nil {
				return http.StatusBadRequest, err
			}
		}
	}
	return 0, nil
}

func checkEscapedRoute(r *http.Request) error {
	if r.Header.Get("X-Warden-Provider") != "" || r.Header.Get("X-Warden-Role") != "" || r.Header.Get("X-Warden-Namespace") != "" {
		return fmt.Errorf("routing overrides are unavailable on escaped paths")
	}
	raw := r.URL.EscapedPath()
	if r.URL.RawPath != "" && raw != r.URL.RawPath {
		return fmt.Errorf("invalid raw path")
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || decoded != r.URL.Path {
		return fmt.Errorf("escaped path disagrees with decoded path")
	}
	if strings.Contains(strings.ToLower(raw), "%25") || strings.Contains(strings.ToLower(raw), "%2e") || strings.Contains(strings.ToLower(raw), "%5c") {
		return fmt.Errorf("ambiguous path encoding")
	}
	prefix, ok := httpproxy.PathAfterGateway(raw)
	path, okDecoded := httpproxy.PathAfterGateway(decoded)
	if !ok || !okDecoded || prefix == "" || path == "" || strings.Contains(raw, "//") {
		return fmt.Errorf("invalid gateway path")
	}
	rawPrefix := strings.TrimSuffix(raw, prefix)
	decodedPrefix := strings.TrimSuffix(decoded, path)
	if rawPrefix != decodedPrefix || !strings.Contains(rawPrefix, "/role/") {
		return fmt.Errorf("gateway routing must use literal segments")
	}
	segments := strings.Split(strings.TrimPrefix(prefix, "/"), "/")
	for i, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("invalid path segment")
		}
		unescaped, err := url.PathUnescape(segment)
		if err != nil {
			return fmt.Errorf("invalid path escape")
		}
		for _, part := range strings.Split(unescaped, "/") {
			if part == "" || part == "." || part == ".." {
				return fmt.Errorf("ambiguous decoded segment")
			}
		}
		if !strings.Contains(strings.ToLower(segment), "%2f") {
			continue
		}
		allowed := (i >= 3 && segments[0] == "api" && segments[1] == "v4" && ((segments[2] == "projects" && i == 3) || (segments[2] == "groups" && i == 3)))
		if len(segments) > 6 && segments[0] == "api" && segments[1] == "v4" && segments[2] == "projects" && segments[4] == "repository" && (segments[5] == "files" || segments[5] == "branches") && i == 6 {
			allowed = true
		}
		if len(segments) > 7 && segments[0] == "api" && segments[1] == "v4" && segments[2] == "projects" && segments[4] == "jobs" && segments[6] == "artifacts" && i == 7 {
			allowed = true
		}
		if !allowed {
			return fmt.Errorf("encoded separator outside an identifier")
		}
	}
	return nil
}

func checkGraphQL(r *http.Request, raw string) error {
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Encoding") != "" {
		return fmt.Errorf("invalid GraphQL request envelope")
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) || len(params) > 1 {
		return fmt.Errorf("GraphQL requires JSON")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 65537))
	if err != nil || len(body) > 65536 {
		return fmt.Errorf("GraphQL body exceeds limit")
	}
	var envelope struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	if err := strictJSON(body, &envelope); err != nil {
		return fmt.Errorf("invalid GraphQL JSON: %w", err)
	}
	docs, err := parseDocuments(raw)
	if err != nil {
		return err
	}
	matched := false
	for _, d := range docs {
		if normalizeDocument(envelope.Query) != normalizeDocument(d.Document) {
			continue
		}
		if err := checkVariables(envelope.Variables, d.Variables); err != nil {
			return err
		}
		matched = true
		break
	}
	if !matched {
		return fmt.Errorf("GraphQL document is not admitted")
	}
	canonical, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	r.Body = io.NopCloser(bytes.NewReader(canonical))
	r.ContentLength = int64(len(canonical))
	r.Header.Set("Content-Type", "application/json")
	return nil
}

func checkVariables(values map[string]any, rules map[string]variableRule) error {
	for key, rule := range rules {
		if rule.Required && values[key] == nil {
			return fmt.Errorf("missing GraphQL variable %s", key)
		}
	}
	for key, value := range values {
		rule, ok := rules[key]
		if !ok {
			return fmt.Errorf("unknown GraphQL variable")
		}
		if value == nil {
			if rule.Required {
				return fmt.Errorf("null GraphQL variable")
			}
			continue
		}
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("GraphQL variable must be a string")
		}
		if rule.Type == "SHA" {
			if len(s) != 40 && len(s) != 64 {
				return fmt.Errorf("invalid SHA")
			}
			if _, err := hex.DecodeString(s); err != nil {
				return fmt.Errorf("invalid SHA")
			}
		}
		if s == "" && rule.Required {
			return fmt.Errorf("empty GraphQL variable")
		}
		if len(rule.AllowedValues) > 0 {
			found := false
			for _, allowed := range rule.AllowedValues {
				if s == allowed {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("GraphQL variable outside allowed values")
			}
		}
	}
	return nil
}

const maxLinkHeaderBytes = 64 << 10
const maxLinkHeaderValues = 64

func rewriteResponse(resp *http.Response, rc httpproxy.RewriteContext) error {
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("upstream redirect refused")
	}
	values := resp.Header.Values("Link")
	if len(values) == 0 {
		return nil
	}
	resp.Header.Del("Link") // Untrusted or malformed links never escape the route.
	if len(values) > maxLinkHeaderValues {
		return nil
	}
	total := 0
	for _, value := range values {
		if len(value) > maxLinkHeaderBytes-total {
			return nil
		}
		total += len(value)
	}
	if rc.Prefix == "" || resp.Request == nil || !strings.HasPrefix(rc.GatewayAPIPath, "/api/v4/") {
		return nil
	}
	base, err := url.Parse(rc.UpstreamBaseURL)
	if err != nil || base.Scheme == "" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil
	}
	origin := base.Scheme + "://" + base.Host
	basePath := strings.TrimRight(base.Path, "/")
	baseRawPath := strings.TrimRight(base.EscapedPath(), "/")
	if resp.Request.URL.Scheme+"://"+resp.Request.URL.Host != origin ||
		resp.Request.URL.Path != basePath+rc.GatewayAPIPath {
		return nil
	}
	apiPrefix := basePath + "/api/v4/"
	rawAPIPrefix := baseRawPath + "/api/v4/"
	var rewritten []string
	for _, v := range values {
		parts, err := splitLinks(v)
		if err != nil {
			return nil
		}
		for _, part := range parts {
			end := strings.IndexByte(part, '>')
			if !strings.HasPrefix(part, "<") || end < 2 {
				return nil
			}
			params, err := parseLinkParams(part[end+1:])
			if err != nil {
				return nil
			}
			target, err := url.Parse(part[1:end])
			if err != nil || target.Scheme+"://"+target.Host != origin || target.User != nil || target.Fragment != "" ||
				!strings.HasPrefix(target.Path, apiPrefix) || !strings.HasPrefix(target.EscapedPath(), rawAPIPrefix) {
				return nil
			}
			if err := checkLinkPath(target); err != nil {
				return nil
			}
			query := ""
			if target.RawQuery != "" {
				query = "?" + target.RawQuery
			}
			gatewayPath := strings.TrimPrefix(target.EscapedPath(), baseRawPath)
			rewritten = append(rewritten, "<"+rc.Prefix+gatewayPath+query+">"+params)
		}
	}
	for _, v := range rewritten {
		resp.Header.Add("Link", v)
	}
	return nil
}

// parseLinkParams accepts only RFC token names and token or quoted values.
// It rebuilds the suffix so unchecked text cannot accompany a rewritten URL.
func parseLinkParams(s string) (string, error) {
	var out strings.Builder
	for i := 0; i < len(s); {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i == len(s) {
			return out.String(), nil
		}
		if s[i] != ';' {
			return "", fmt.Errorf("invalid Link parameter")
		}
		i++
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		start := i
		for i < len(s) && linkTokenByte(s[i]) {
			i++
		}
		if start == i {
			return "", fmt.Errorf("empty Link parameter name")
		}
		name := s[start:i]
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i == len(s) || s[i] != '=' {
			return "", fmt.Errorf("Link parameter has no value")
		}
		i++
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		start = i
		if i < len(s) && s[i] == '"' {
			i++
			closed := false
			for i < len(s) {
				c := s[i]
				if c == '<' || c == '>' || c < ' ' || c > '~' {
					return "", fmt.Errorf("unsafe Link parameter")
				}
				if c == '\\' {
					i++
					if i == len(s) || s[i] < ' ' || s[i] > '~' || s[i] == '<' || s[i] == '>' {
						return "", fmt.Errorf("invalid Link escape")
					}
					i++
					continue
				}
				i++
				if c == '"' {
					closed = true
					break
				}
			}
			if !closed {
				return "", fmt.Errorf("unterminated Link parameter")
			}
		} else {
			for i < len(s) && linkTokenByte(s[i]) {
				i++
			}
			if i == start {
				return "", fmt.Errorf("empty Link parameter value")
			}
		}
		out.WriteString("; ")
		out.WriteString(name)
		out.WriteByte('=')
		out.WriteString(s[start:i])
	}
	return out.String(), nil
}

func linkTokenByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))
}

func checkLinkPath(u *url.URL) error {
	raw := u.EscapedPath()
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "%25") || strings.Contains(lower, "%2e") || strings.Contains(lower, "%5c") || strings.Contains(raw, "//") {
		return fmt.Errorf("unsafe link")
	}
	return nil
}

func splitLinks(v string) ([]string, error) {
	var parts []string
	start := 0
	angle := false
	quoted := false
	escaped := false
	for i, c := range v {
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && quoted {
			escaped = true
			continue
		}
		if c == '"' {
			quoted = !quoted
			continue
		}
		if c == '<' && !quoted {
			if angle {
				return nil, fmt.Errorf("nested link")
			}
			angle = true
		}
		if c == '>' && !quoted {
			if !angle {
				return nil, fmt.Errorf("unbalanced link")
			}
			angle = false
		}
		if c == ',' && !quoted && !angle {
			parts = append(parts, strings.TrimSpace(v[start:i]))
			start = i + 1
		}
	}
	if angle || quoted {
		return nil, fmt.Errorf("unbalanced link")
	}
	parts = append(parts, strings.TrimSpace(v[start:]))
	return parts, nil
}
