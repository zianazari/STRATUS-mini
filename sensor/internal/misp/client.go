// Package misp talks to a MISP instance over its REST API, using only the
// standard library. Every endpoint used here is documented in MISP's own
// OpenAPI spec (app/webroot/doc/openapi.yaml, checked against v2.5.54):
//
//	GET  /servers/getVersion                       Version
//	POST /events/index                             FindEvent (by eventinfo)
//	POST /events/add                               AddEvent
//	POST /events/addTag/{event}/{tag}/local:0      TagEvent
//	POST /attributes/add/{event}                   AddAttribute
//	POST /attributes/addTag/{attr}/{tag}/local:0   TagAttribute
//	POST /attributes/restSearch                    SearchAttributes
//	POST /sightings/add/{attr}                     AddSighting
//	GET  /tags/search/{pattern}                    EnsureTag (find)
//	POST /tags/add                                 EnsureTag (create)
//	POST /galaxies/update                          UpdateGalaxies
//	GET  /taxonomies                               EnableTaxonomy (find)
//	POST /taxonomies/enable/{id}                   EnableTaxonomy
//
// Two behaviours seen on a live MISP 2.5.54 that the spec does not state:
// tags/search finds nothing for an exact name and needs SQL wildcards
// ("%tlp:amber%"), and tags/add with an existing name answers HTTP 200 with
// the existing tag.
//
// MISP authenticates with the user's API key in the Authorization header.
// MISP sends most numbers as JSON strings ("id": "12"); the ID and Bool
// types accept either form.
package misp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client is a MISP REST client.
type Client struct {
	base string
	key  string
	http *http.Client
}

// New returns a client for baseURL (e.g. https://misp.local). Set
// insecureTLS only for a local instance with a self-signed certificate.
func New(baseURL, key string, insecureTLS bool) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("misp: bad URL %q", baseURL)
	}
	if key == "" {
		return nil, errors.New("misp: API key is empty (set MISP_KEY)")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if insecureTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // opt-in, local self-signed MISP only
	}
	return &Client{base: strings.TrimRight(baseURL, "/"), key: key, http: &http.Client{Transport: tr, Timeout: 30 * time.Second}}, nil
}

// APIError is a non-2xx answer from MISP.
type APIError struct {
	Method, Path string
	Status       int
	Message      string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("misp: %s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Message)
}

// NotFound reports whether err is a MISP 404.
func NotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("misp: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return fmt.Errorf("misp: %s %s: reading body: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &APIError{Method: method, Path: path, Status: resp.StatusCode, Message: errorMessage(data)}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("misp: %s %s: unexpected response (%w): %.200s", method, path, err, data)
	}
	return nil
}

// errorMessage extracts MISP's {"name","message","errors"} error body.
func errorMessage(data []byte) string {
	var e struct {
		Name    string          `json:"name"`
		Message string          `json:"message"`
		Errors  json.RawMessage `json:"errors"`
	}
	if json.Unmarshal(data, &e) == nil && (e.Message != "" || e.Name != "") {
		msg := e.Message
		if msg == "" {
			msg = e.Name
		}
		if len(e.Errors) > 0 && string(e.Errors) != "null" && string(e.Errors) != "[]" {
			msg += " " + string(e.Errors)
		}
		return truncate(msg, 300)
	}
	return truncate(strings.TrimSpace(string(data)), 300)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// ID is a MISP numeric ID, sent as a string but sometimes as a number.
type ID string

// UnmarshalJSON accepts "12" and 12.
func (id *ID) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*id = ID(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return fmt.Errorf("misp: id %s: %w", b, err)
	}
	*id = ID(n.String())
	return nil
}

// Bool accepts true, "1", 1 and their false forms.
type Bool bool

// UnmarshalJSON implements json.Unmarshaler.
func (v *Bool) UnmarshalJSON(b []byte) error {
	switch strings.Trim(string(b), `"`) {
	case "true", "1":
		*v = true
	case "false", "0", "", "null":
		*v = false
	default:
		return fmt.Errorf("misp: bool %s", b)
	}
	return nil
}

// Tag is a MISP tag as it appears in responses.
type Tag struct {
	ID   ID     `json:"id"`
	Name string `json:"name"`
}

// Event is the part of a MISP event this package reads.
type Event struct {
	ID   ID     `json:"id"`
	UUID string `json:"uuid"`
	Info string `json:"info"`
	Date string `json:"date"`
	Tag  []Tag  `json:"Tag"`
}

// Attribute is the part of a MISP attribute this package reads.
type Attribute struct {
	ID       ID     `json:"id"`
	UUID     string `json:"uuid"`
	EventID  ID     `json:"event_id"`
	Category string `json:"category"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	ToIDs    Bool   `json:"to_ids"`
	Comment  string `json:"comment"`
	Tag      []Tag  `json:"Tag"`
	Event    *struct {
		ID   ID     `json:"id"`
		Info string `json:"info"`
	} `json:"Event"`
}

// HasTag reports whether the attribute carries a tag.
func (a Attribute) HasTag(name string) bool {
	for _, t := range a.Tag {
		if t.Name == name {
			return true
		}
	}
	return false
}

// Version returns the MISP version; it doubles as an authentication check.
func (c *Client) Version(ctx context.Context) (string, error) {
	var out struct {
		Version string `json:"version"`
	}
	if err := c.do(ctx, http.MethodGet, "/servers/getVersion", nil, &out); err != nil {
		return "", err
	}
	return out.Version, nil
}

// FindEvent returns the event whose info is exactly info. MISP's eventinfo
// filter is a substring match, so the result is filtered here.
func (c *Client) FindEvent(ctx context.Context, info string) (*Event, error) {
	var out []Event
	if err := c.do(ctx, http.MethodPost, "/events/index", map[string]any{"eventinfo": info}, &out); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Info == info {
			return &out[i], nil
		}
	}
	return nil, nil
}

// NewEvent is what AddEvent sends (EventNoId in the spec).
type NewEvent struct {
	Info          string `json:"info"`
	Date          string `json:"date"`            // YYYY-MM-DD
	ThreatLevelID string `json:"threat_level_id"` // 1 high, 2 medium, 3 low, 4 undefined
	Analysis      string `json:"analysis"`        // 0 initial, 1 ongoing, 2 complete
	Distribution  string `json:"distribution"`    // 0 your organisation only
	Published     bool   `json:"published"`
}

// AddEvent creates an event.
func (c *Client) AddEvent(ctx context.Context, e NewEvent) (*Event, error) {
	var out struct {
		Event Event `json:"Event"`
	}
	if err := c.do(ctx, http.MethodPost, "/events/add", e, &out); err != nil {
		return nil, err
	}
	if out.Event.ID == "" {
		return nil, errors.New("misp: events/add returned no event id")
	}
	return &out.Event, nil
}

// tagResult is the {saved, success, errors} answer of the addTag endpoints.
type tagResult struct {
	Saved   Bool            `json:"saved"`
	Success json.RawMessage `json:"success"`
	Errors  json.RawMessage `json:"errors"`
}

func (r tagResult) err(what string) error {
	if r.Saved {
		return nil
	}
	// MISP answers saved=false when the tag is already attached; that is
	// the state we want, so it is not an error.
	if bytes.Contains(bytes.ToLower(r.Errors), []byte("already")) || bytes.Contains(bytes.ToLower(r.Success), []byte("already")) {
		return nil
	}
	return fmt.Errorf("misp: %s: not saved: %s %s", what, r.Success, r.Errors)
}

// TagEvent attaches a tag (by ID) to an event, globally (local:0) so it is
// shared with the event.
func (c *Client) TagEvent(ctx context.Context, eventID, tagID ID) error {
	var out tagResult
	p := fmt.Sprintf("/events/addTag/%s/%s/local:0", url.PathEscape(string(eventID)), url.PathEscape(string(tagID)))
	if err := c.do(ctx, http.MethodPost, p, nil, &out); err != nil {
		return err
	}
	return out.err("events/addTag")
}

// TagAttribute attaches a tag (by ID) to an attribute.
func (c *Client) TagAttribute(ctx context.Context, attrID, tagID ID) error {
	var out tagResult
	p := fmt.Sprintf("/attributes/addTag/%s/%s/local:0", url.PathEscape(string(attrID)), url.PathEscape(string(tagID)))
	if err := c.do(ctx, http.MethodPost, p, nil, &out); err != nil {
		return err
	}
	return out.err("attributes/addTag")
}

// NewAttribute is what AddAttribute sends (AttributeNoId in the spec).
type NewAttribute struct {
	Category     string `json:"category"`
	Type         string `json:"type"`
	Value        string `json:"value"`
	ToIDs        bool   `json:"to_ids"`
	Comment      string `json:"comment,omitempty"`
	Distribution string `json:"distribution"` // 5 = inherit from the event
}

// AddAttribute adds an attribute to an event.
func (c *Client) AddAttribute(ctx context.Context, eventID ID, a NewAttribute) (*Attribute, error) {
	var out struct {
		Attribute Attribute `json:"Attribute"`
	}
	if err := c.do(ctx, http.MethodPost, "/attributes/add/"+url.PathEscape(string(eventID)), a, &out); err != nil {
		return nil, err
	}
	if out.Attribute.ID == "" {
		return nil, errors.New("misp: attributes/add returned no attribute id")
	}
	return &out.Attribute, nil
}

// AttributeQuery is a subset of the attributes/restSearch filter.
type AttributeQuery struct {
	EventID          ID       `json:"eventid,omitempty"`
	Type             string   `json:"type,omitempty"`
	Value            string   `json:"value,omitempty"`
	Tags             []string `json:"tags,omitempty"`
	ToIDs            *bool    `json:"to_ids,omitempty"`
	IncludeEventTags bool     `json:"includeEventTags,omitempty"`
	Limit            int      `json:"limit,omitempty"`
}

// SearchAttributes runs attributes/restSearch (JSON format).
func (c *Client) SearchAttributes(ctx context.Context, q AttributeQuery) ([]Attribute, error) {
	body := struct {
		ReturnFormat string `json:"returnFormat"`
		AttributeQuery
	}{"json", q}
	var out struct {
		Response struct {
			Attribute []Attribute `json:"Attribute"`
		} `json:"response"`
	}
	if err := c.do(ctx, http.MethodPost, "/attributes/restSearch", body, &out); err != nil {
		return nil, err
	}
	return out.Response.Attribute, nil
}

// AddSighting records that an attribute was seen again, now.
func (c *Client) AddSighting(ctx context.Context, attrID ID) error {
	return c.do(ctx, http.MethodPost, "/sightings/add/"+url.PathEscape(string(attrID)), nil, nil)
}

// EnsureTag returns the ID of the tag with exactly this name, creating it if
// it does not exist. Creating tags needs a user with tag editor rights.
func (c *Client) EnsureTag(ctx context.Context, name, colour string) (ID, error) {
	var found []struct {
		Tag Tag `json:"Tag"`
	}
	// A wildcard search (exact names find nothing, see the package doc);
	// the exact match is picked below.
	err := c.do(ctx, http.MethodGet, "/tags/search/"+url.PathEscape("%"+name+"%"), nil, &found)
	if err != nil && !NotFound(err) {
		return "", err
	}
	for _, f := range found {
		if f.Tag.Name == name && f.Tag.ID != "" {
			return f.Tag.ID, nil
		}
	}
	// The spec documents a bare Tag as the answer; accept {"Tag": ...} too.
	var raw json.RawMessage
	if err := c.do(ctx, http.MethodPost, "/tags/add", map[string]any{"name": name, "colour": colour, "exportable": true}, &raw); err != nil {
		return "", err
	}
	var wrapped struct {
		Tag Tag `json:"Tag"`
	}
	var bare Tag
	if json.Unmarshal(raw, &wrapped) == nil && wrapped.Tag.ID != "" {
		return wrapped.Tag.ID, nil
	}
	if json.Unmarshal(raw, &bare) == nil && bare.ID != "" {
		return bare.ID, nil
	}
	return "", fmt.Errorf("misp: tags/add %q returned no tag id: %.200s", name, raw)
}

// UpdateGalaxies loads the galaxies bundled with MISP (including
// mitre-attack-pattern) into the database. It is slow (tens of seconds).
func (c *Client) UpdateGalaxies(ctx context.Context) error {
	var out struct {
		Saved   Bool   `json:"saved"`
		Message string `json:"message"`
		Name    string `json:"name"`
	}
	if err := c.do(ctx, http.MethodPost, "/galaxies/update", nil, &out); err != nil {
		return err
	}
	if !out.Saved {
		return fmt.Errorf("misp: galaxies/update: %s %s", out.Name, out.Message)
	}
	return nil
}

// EnableTaxonomy enables a bundled taxonomy by namespace (e.g. "tlp"), so
// its tags show as taxonomy tags in MISP. MISP ships with all of them
// disabled.
func (c *Client) EnableTaxonomy(ctx context.Context, namespace string) (already bool, err error) {
	var list []struct {
		Taxonomy struct {
			ID        ID     `json:"id"`
			Namespace string `json:"namespace"`
			Enabled   Bool   `json:"enabled"`
		} `json:"Taxonomy"`
	}
	if err := c.do(ctx, http.MethodGet, "/taxonomies", nil, &list); err != nil {
		return false, err
	}
	for _, t := range list {
		if t.Taxonomy.Namespace != namespace {
			continue
		}
		if t.Taxonomy.Enabled {
			return true, nil
		}
		return false, c.do(ctx, http.MethodPost, "/taxonomies/enable/"+url.PathEscape(string(t.Taxonomy.ID)), nil, nil)
	}
	return false, fmt.Errorf("misp: no taxonomy %q (run taxonomies/update in MISP)", namespace)
}

// GalaxyTag returns the MISP galaxy tag for an ATT&CK technique, given its
// name as in detections/attack-ics.tsv. MISP's mitre-attack-pattern galaxy
// names clusters "<name> - <ID>", and a sub-technique only by its own name:
// T1692.002 "Unauthorized Message: Reporting Message" is
// misp-galaxy:mitre-attack-pattern="Reporting Message - T1692.002".
func GalaxyTag(id, name string) string {
	if _, sub, ok := strings.Cut(name, ": "); ok {
		name = sub
	}
	return `misp-galaxy:mitre-attack-pattern="` + name + " - " + id + `"`
}

// ThreatLevel maps a rule severity to MISP's threat_level_id.
func ThreatLevel(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "1"
	case "medium":
		return "2"
	case "low":
		return "3"
	}
	return strconv.Itoa(4)
}
