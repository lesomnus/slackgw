package gateway

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	authv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	authclient "k8s.io/client-go/kubernetes/typed/authentication/v1"
	"k8s.io/client-go/rest"
)

const issuer = "https://token.actions.githubusercontent.com"

var errInvalid = errors.New("invalid credential")

type Auth struct {
	audience string
	verifier *oidc.IDTokenVerifier
	reviews  authclient.TokenReviewInterface
}

func NewAuth(c *Config) (*Auth, error) {
	ctx := oidc.ClientContext(context.Background(), &http.Client{Timeout: 5 * time.Second})
	keys := oidc.NewRemoteKeySet(ctx, issuer+"/.well-known/jwks")
	a := &Auth{audience: c.Audience, verifier: oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: c.Audience, SupportedSigningAlgs: []string{oidc.RS256}})}
	for _, g := range c.Grants {
		if g.Kubernetes == nil {
			continue
		}
		cfg, err := rest.InClusterConfig()
		if err != nil {
			return nil, err
		}
		client, err := authclient.NewForConfig(cfg)
		if err != nil {
			return nil, err
		}
		a.reviews = client.TokenReviews()
		break
	}
	return a, nil
}

type claims struct {
	Repository string `json:"repository"`
	ID         string `json:"repository_id"`
	Ref        string `json:"ref"`
	Workflow   string `json:"workflow_ref"`
	Job        string `json:"job_workflow_ref"`
	Event      string `json:"event_name"`
}

// Only the configured workflow itself can send. A different reusable job
// must not inherit the permissions of its caller.
func (h GitHub) matches(c claims) bool {
	wf := h.Repository + "/" + h.Workflow + "@" + h.Ref
	return c.Repository == h.Repository && c.ID == h.RepositoryID && c.Ref == h.Ref && c.Workflow == wf && (c.Job == "" || c.Job == wf) && c.Event == h.Event
}

func (a *Auth) check(ctx context.Context, g Grant, token string) (string, error) {
	if h := g.GitHub; h != nil {
		id, err := a.verifier.Verify(ctx, token)
		if err != nil || len(id.Audience) != 1 {
			return "", errInvalid
		}
		var c claims
		if id.Claims(&c) != nil {
			return "", errInvalid
		}
		if !h.matches(c) {
			return "", nil
		}
		return c.Workflow, nil
	}
	review, err := a.reviews.Create(ctx, &authv1.TokenReview{Spec: authv1.TokenReviewSpec{Token: token, Audiences: []string{a.audience}}}, metav1.CreateOptions{})
	if err != nil {
		return "", errors.New("token review unavailable")
	}
	s := review.Status
	if !s.Authenticated || s.Error != "" || !slices.Contains(s.Audiences, a.audience) {
		return "", errInvalid
	}
	if s.User.Username != g.Kubernetes.username() {
		return "", nil
	}
	return s.User.Username, nil
}
