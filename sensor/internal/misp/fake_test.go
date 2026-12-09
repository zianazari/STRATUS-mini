package misp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeMISP is an in-memory MISP covering the endpoints this package uses,
// with the response shapes of the OpenAPI spec (string IDs, wrapped
// Event/Attribute objects). It is not MISP: the live check against a real
// instance is in docs/misp.md.
type fakeMISP struct {
	t   *testing.T
	key string

	mu         sync.Mutex
	down       bool
	tlpEnabled bool
	nextID     int
	events     map[string]*fakeEvent
	attrs      map[string]*fakeAttr
	tags       map[string]string // name -> id
	sights     map[string]int    // attribute id -> count
	requests   []string
}

type fakeEvent struct {
	ID, Info, Date, ThreatLevel string
	Tags                        []string
}

type fakeAttr struct {
	ID, EventID, Category, Type, Value, Comment string
	ToIDs                                       bool
	Tags                                        []string
}

func newFake(t *testing.T) (*fakeMISP, *Client) {
	f := &fakeMISP{t: t, key: "test-key-0123456789", events: map[string]*fakeEvent{}, attrs: map[string]*fakeAttr{},
		tags: map[string]string{}, sights: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, f.key, false)
	if err != nil {
		t.Fatal(err)
	}
	return f, c
}

func (f *fakeMISP) id() string { f.nextID++; return strconv.Itoa(f.nextID) }

func (f *fakeMISP) tagNames(ids []string) []map[string]string {
	out := []map[string]string{}
	for _, name := range ids {
		out = append(out, map[string]string{"id": f.tags[name], "name": name})
	}
	return out
}

func (f *fakeMISP) tagByID(id string) string {
	for n, i := range f.tags {
		if i == id {
			return n
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeMISP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if f.down {
		http.Error(w, `{"name":"down","message":"Service unavailable"}`, http.StatusServiceUnavailable)
		return
	}
	if r.Header.Get("Authorization") != f.key {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"name": "Authentication failed.", "message": "Authentication failed."})
		return
	}
	var body map[string]any
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	str := func(k string) string { s, _ := body[k].(string); return s }
	p := r.URL.Path
	parts := strings.Split(strings.Trim(p, "/"), "/")

	switch {
	case p == "/servers/getVersion":
		writeJSON(w, map[string]any{"version": "2.5.54", "perm_sync": false})

	case p == "/events/index":
		out := []map[string]any{}
		for _, e := range f.events {
			if strings.Contains(e.Info, str("eventinfo")) {
				out = append(out, map[string]any{"id": e.ID, "info": e.Info})
			}
		}
		writeJSON(w, out)

	case p == "/events/add":
		e := &fakeEvent{ID: f.id(), Info: str("info"), Date: str("date"), ThreatLevel: str("threat_level_id")}
		f.events[e.ID] = e
		writeJSON(w, map[string]any{"Event": map[string]any{"id": e.ID, "info": e.Info, "uuid": "uuid-" + e.ID}})

	case len(parts) == 5 && parts[1] == "addTag" && parts[4] == "local:0":
		name := f.tagByID(parts[3])
		if name == "" {
			http.Error(w, `{"name":"Invalid tag","message":"Invalid tag"}`, http.StatusNotFound)
			return
		}
		var list *[]string
		if parts[0] == "events" {
			if e := f.events[parts[2]]; e != nil {
				list = &e.Tags
			}
		} else if a := f.attrs[parts[2]]; a != nil {
			list = &a.Tags
		}
		if list == nil {
			http.Error(w, `{"name":"Invalid target","message":"Invalid target"}`, http.StatusNotFound)
			return
		}
		if slices.Contains(*list, name) {
			writeJSON(w, map[string]any{"saved": false, "errors": "Tag is already attached to this event."})
			return
		}
		*list = append(*list, name)
		writeJSON(w, map[string]any{"saved": true, "success": "Tag added.", "check_publish": true})

	case len(parts) == 3 && parts[0] == "attributes" && parts[1] == "add":
		if f.events[parts[2]] == nil {
			http.Error(w, `{"name":"Invalid event","message":"Invalid event"}`, http.StatusNotFound)
			return
		}
		toIDs, _ := body["to_ids"].(bool)
		a := &fakeAttr{ID: f.id(), EventID: parts[2], Category: str("category"), Type: str("type"), Value: str("value"), Comment: str("comment"), ToIDs: toIDs}
		f.attrs[a.ID] = a
		writeJSON(w, map[string]any{"Attribute": map[string]any{"id": a.ID, "event_id": a.EventID, "type": a.Type, "value": a.Value, "to_ids": a.ToIDs, "uuid": "uuid-" + a.ID}})

	case p == "/attributes/restSearch":
		var wantTags []string
		if ts, ok := body["tags"].([]any); ok {
			for _, t := range ts {
				wantTags = append(wantTags, t.(string))
			}
		}
		out := []map[string]any{}
		for _, a := range f.attrs {
			e := f.events[a.EventID]
			if v := str("eventid"); v != "" && a.EventID != v {
				continue
			}
			if v := str("type"); v != "" && a.Type != v {
				continue
			}
			if v := str("value"); v != "" && a.Value != v {
				continue
			}
			if v, ok := body["to_ids"].(bool); ok && a.ToIDs != v {
				continue
			}
			tags := slices.Clone(a.Tags)
			if include, _ := body["includeEventTags"].(bool); include {
				tags = append(tags, e.Tags...)
			}
			if len(wantTags) > 0 && !slices.ContainsFunc(wantTags, func(t string) bool {
				return slices.Contains(a.Tags, t) || slices.Contains(e.Tags, t)
			}) {
				continue
			}
			out = append(out, map[string]any{"id": a.ID, "event_id": a.EventID, "type": a.Type, "value": a.Value, "to_ids": a.ToIDs,
				"comment": a.Comment, "uuid": "uuid-" + a.ID, "Tag": f.tagNames(tags), "Event": map[string]any{"id": e.ID, "info": e.Info}})
		}
		writeJSON(w, map[string]any{"response": map[string]any{"Attribute": out}})

	case len(parts) == 3 && parts[0] == "sightings" && parts[1] == "add":
		if f.attrs[parts[2]] == nil {
			http.Error(w, `{"name":"Invalid attribute","message":"Invalid attribute"}`, http.StatusNotFound)
			return
		}
		f.sights[parts[2]]++
		writeJSON(w, map[string]any{"Sighting": map[string]any{"id": f.id(), "attribute_id": parts[2]}})

	case len(parts) == 3 && parts[0] == "tags" && parts[1] == "search":
		// Like live MISP 2.5.54: a term without % wildcards finds nothing.
		term := strings.TrimPrefix(p, "/tags/search/")
		out := []map[string]any{}
		if strings.HasPrefix(term, "%") && strings.HasSuffix(term, "%") && len(term) > 2 {
			for name, id := range f.tags {
				if strings.Contains(name, term[1:len(term)-1]) {
					out = append(out, map[string]any{"Tag": map[string]any{"id": id, "name": name}})
				}
			}
		}
		writeJSON(w, out)

	case p == "/tags/add":
		// Like live MISP 2.5.54: an existing name returns the existing tag.
		name := str("name")
		if _, ok := f.tags[name]; !ok {
			f.tags[name] = f.id()
		}
		writeJSON(w, map[string]any{"Tag": map[string]any{"id": f.tags[name], "name": name}})

	case p == "/taxonomies":
		writeJSON(w, []map[string]any{
			{"Taxonomy": map[string]any{"id": "3", "namespace": "tlp", "enabled": f.tlpEnabled}},
			{"Taxonomy": map[string]any{"id": "4", "namespace": "pap", "enabled": false}},
		})

	case p == "/taxonomies/enable/3":
		f.tlpEnabled = true
		writeJSON(w, map[string]any{"saved": true, "success": "Taxonomy enabled", "name": "Taxonomy enabled"})

	case p == "/galaxies/update":
		writeJSON(w, map[string]any{"saved": true, "success": true, "name": "Galaxies updated.", "message": "Galaxies updated."})

	default:
		f.t.Errorf("fake MISP: unexpected %s %s", r.Method, p)
		http.NotFound(w, r)
	}
}

// helpers for assertions

func (f *fakeMISP) eventsByInfo() map[string]*fakeEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]*fakeEvent{}
	for _, e := range f.events {
		out[e.Info] = e
	}
	return out
}

func (f *fakeMISP) attrsOf(eventID string) []*fakeAttr {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*fakeAttr
	for _, a := range f.attrs {
		if a.EventID == eventID {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b *fakeAttr) int { return strings.Compare(a.Type+a.Value, b.Type+b.Value) })
	return out
}
