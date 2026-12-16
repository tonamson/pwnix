package api

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"rtresearch/internal/domain"
	"rtresearch/internal/providers"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

type Tester interface {
	TestConnection(ctx context.Context, profile domain.ProviderProfile, creds providers.Credentials, model string) (providers.Usage, error)
}

type Deps struct {
	Store  *store.Store
	Sealer *secrets.Sealer
	Auth   *Auth
	Tester Tester
	Now    func() time.Time
}

type Server struct {
	deps   Deps
	router chi.Router
}

func New(deps Deps) *Server {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	s := &Server{deps: deps}
	r := chi.NewRouter()
	r.Get("/api/v1/health", s.handleHealth)
	r.Post("/api/v1/auth/login", deps.Auth.Login)
	r.Group(func(pr chi.Router) {
		pr.Use(deps.Auth.Middleware)
		pr.Post("/api/v1/auth/logout", deps.Auth.Logout)
		pr.Route("/api/v1/providers", func(pr chi.Router) {
			pr.Get("/", s.listProviders)
			pr.Post("/", s.createProvider)
			pr.Get("/{id}", s.getProvider)
			pr.Put("/{id}", s.updateProvider)
			pr.Delete("/{id}", s.deleteProvider)
			pr.Post("/{id}/test", s.testProvider)
		})
		pr.Get("/api/v1/stats/usage", s.usageStats)
	})
	s.router = r
	return s
}

func (s *Server) Handler() http.Handler { return s.router }

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
