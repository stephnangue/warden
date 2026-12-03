package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

// Resource is the structure returned by the system backend within Warden.
type Resource struct {
	// Data is the actual contents of the resource. The format of the data
	// is arbitrary and depend on the resource.
	Data map[string]any `json:"data"`

	// Warnings are the server's warnings about the request, each once: the
	// ones an endpoint puts in its data, then the response's own, such as a
	// parameter the endpoint ignored. Data keeps its "warnings" as sent.
	Warnings []string `json:"warnings,omitempty"`
}

// ParseResource is used to parse a resource value from JSON from an io.Reader.
func ParseResource(r io.Reader) (*Resource, error) {
	// First read the data into a buffer. Not super efficient but we want to
	// know if we actually have a body or not.
	var buf bytes.Buffer

	// io.Reader is treated like a stream and cannot be read
	// multiple times. Duplicating this stream using TeeReader
	// to use this data in case there is no top-level data from
	// api response
	var teebuf bytes.Buffer
	tee := io.TeeReader(r, &teebuf)

	_, err := buf.ReadFrom(tee)
	if err != nil {
		return nil, err
	}
	if buf.Len() == 0 {
		return nil, nil
	}

	// First decode the body as the server writes it: the data, and the
	// warnings the request raised. Warnings of another shape are not the
	// server's, and leave a raw body as it was.
	var envelope struct {
		Data     map[string]any `json:"data"`
		Warnings any            `json:"warnings"`
	}
	dec := json.NewDecoder(&buf)
	dec.UseNumber()
	if err := dec.Decode(&envelope); err != nil {
		return nil, err
	}
	resource := Resource{Data: envelope.Data}
	warnings := parseWarnings(envelope.Warnings)

	// If the resource is null, add raw data to resource data if present
	if resource.Data == nil {
		data := make(map[string]interface{})
		dec := json.NewDecoder(&teebuf)
		dec.UseNumber()
		if err := dec.Decode(&data); err != nil {
			return nil, err
		}

		// Warnings alone are the server's answer with no data.
		if warnings != nil && onlyKeys(data, "data", "warnings") {
			resource.Warnings = warnings
			return &resource, nil
		}

		errRaw, errPresent := data["errors"]

		// if only errors are present in the resp.Body return nil
		// to return value not found as it does not have any raw data
		if len(data) == 1 && errPresent {
			return nil, nil
		}

		// if errors are present along with raw data return the error
		if errPresent {
			var errStrArray []string
			errBytes, err := json.Marshal(errRaw)
			if err != nil {
				return nil, err
			}
			if err := json.Unmarshal(errBytes, &errStrArray); err != nil {
				return nil, err
			}
			return nil, errors.New(strings.Join(errStrArray, " "))
		}

		// if any raw data is present in resp.Body, add it to secret
		if len(data) > 0 {
			resource.Data = data
		}
	}

	// An endpoint may put the same warning in its data and in the response,
	// for clients that read only one of them.
	resource.Warnings = parseWarnings(resource.Data["warnings"])
	for _, w := range warnings {
		if !slices.Contains(resource.Warnings, w) {
			resource.Warnings = append(resource.Warnings, w)
		}
	}
	return &resource, nil
}

// dataWithWarnings returns the resource's data with its "warnings" set to
// Warnings, for a typed output decoded from the data: its Warnings field then
// carries the response's own warnings too. Data itself is left as sent, and
// returned as is when there are none.
func (r *Resource) dataWithWarnings() map[string]any {
	if len(r.Warnings) == 0 {
		return r.Data
	}
	data := make(map[string]any, len(r.Data)+1)
	for k, v := range r.Data {
		data[k] = v
	}
	data["warnings"] = r.Warnings
	return data
}

// onlyKeys reports whether every key of m is one of keys.
func onlyKeys(m map[string]any, keys ...string) bool {
	for k := range m {
		if !slices.Contains(keys, k) {
			return false
		}
	}
	return true
}
