package web

import (
	"context"
	"net/http"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/llm"
)

const llmCheckTimeout = 60 * time.Second

// ModelGateway is the part of the Model Gateway the UI needs. The UI only runs the fixed
// self-test; it never sends operator input or target data to the model.
type ModelGateway interface {
	Check(ctx context.Context) llm.CheckResult
	Model(p llm.Profile) string
	Endpoint() string
}

type llmView struct {
	Endpoint string
	Local    bool
	Profiles []llm.ProfileStatus
	Embedder string
	Result   *llm.CheckResult
}

func (s *Server) llmView() *llmView {
	v := &llmView{Endpoint: s.llm.Endpoint(), Local: s.cfg.LLM.EndpointIsLocal(), Embedder: s.llm.Model(llm.ProfileEmbedder)}
	for _, p := range llm.ChatProfiles {
		v.Profiles = append(v.Profiles, llm.ProfileStatus{Profile: p, Model: s.llm.Model(p)})
	}
	return v
}

func (s *Server) handleLLM(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "llm.html", "LLM", s.llmView())
}

func (s *Server) handleLLMCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), llmCheckTimeout)
	defer cancel()
	res := s.llm.Check(ctx)
	s.record(r.Context(), "ui.operation", map[string]any{
		"operation": "llm.check", "endpoint": res.Endpoint, "ok": res.OK, "reachable": res.Reachable,
		"structured": res.Structured, "errors": res.Errors,
	})
	v := s.llmView()
	v.Result, v.Profiles = &res, res.Profiles
	s.render(w, r, http.StatusOK, "llm.html", "LLM", v)
}
