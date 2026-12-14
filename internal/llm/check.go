package llm

import (
	"context"
	"net/http"
	"slices"
	"sort"
)

// ProfileStatus is the check result for one model profile.
type ProfileStatus struct {
	Profile Profile `json:"profile"`
	Model   string  `json:"model"`
	// Listed reports whether the endpoint lists the model. It is false when the endpoint does not
	// implement the model list, which some servers do not.
	Listed bool `json:"listed"`
}

// CheckResult is the outcome of the start-up capability check (design §12.3: connectivity and
// structured-output capability are confirmed before a scan starts).
type CheckResult struct {
	Endpoint   string          `json:"endpoint"`
	Reachable  bool            `json:"reachable"`
	ModelList  bool            `json:"model_list"`
	Profiles   []ProfileStatus `json:"profiles"`
	Structured bool            `json:"structured"`
	Embedder   string          `json:"embedder,omitempty"`
	Errors     []string        `json:"errors"`
	OK         bool            `json:"ok"`
}

var checkSchema = MustCompileSchema(`{
  "type": "object",
  "properties": {"ok": {"type": "boolean", "const": true}},
  "required": ["ok"],
  "additionalProperties": false
}`)

// Check verifies that the endpoint answers and that every chat profile can produce validated
// structured output. It sends only a fixed self-test prompt, never target data.
func (g *Gateway) Check(ctx context.Context) CheckResult {
	res := CheckResult{Endpoint: g.base, Errors: []string{}, Embedder: g.cfg.EmbedderModel}

	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	var listed []string
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.base+"/models", nil)
	if err == nil {
		err = g.send(req, &list)
	}
	if err == nil {
		res.Reachable, res.ModelList = true, true
		for _, m := range list.Data {
			listed = append(listed, m.ID)
		}
		sort.Strings(listed)
	}

	// Check each distinct model once; several profiles usually share a model.
	checked := map[string]error{}
	for _, p := range ChatProfiles {
		model := g.Model(p)
		st := ProfileStatus{Profile: p, Model: model, Listed: slices.Contains(listed, model)}
		res.Profiles = append(res.Profiles, st)
		if model == "" {
			res.Errors = append(res.Errors, "no model configured for profile "+string(p))
			continue
		}
		cerr, done := checked[model]
		if !done {
			var out struct {
				OK bool `json:"ok"`
			}
			_, cerr = g.Structured(ctx, Request{Profile: p, MaxOutputTokens: 64,
				Messages: []Message{{Role: "user", Content: `Self-test. Reply with the JSON object {"ok": true}.`}}}, checkSchema, &out)
			checked[model] = cerr
			if cerr != nil {
				res.Errors = append(res.Errors, "model "+model+": "+cerr.Error())
			}
		}
		if cerr == nil {
			res.Reachable = true
		}
	}
	res.Structured = len(checked) > 0
	for _, cerr := range checked {
		if cerr != nil {
			res.Structured = false
		}
	}
	if !res.Reachable && len(res.Errors) == 0 {
		res.Errors = append(res.Errors, "endpoint is not reachable")
	}
	res.OK = res.Reachable && res.Structured && len(res.Errors) == 0
	return res
}
