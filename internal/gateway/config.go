package gateway

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"

	"go.yaml.in/yaml/v3"
	"golang.org/x/time/rate"
)

type Config struct {
	Audience string  `yaml:"audience"`
	Grants   []Grant `yaml:"grants"`
}

type Grant struct {
	Name         string      `yaml:"name"`
	Channel      string      `yaml:"channel"`
	Display      string      `yaml:"display"`
	PerMinute    int         `yaml:"perMinute"`
	AllowReplies bool        `yaml:"allowReplies,omitempty"`
	GitHub       *GitHub     `yaml:"github"`
	Kubernetes   *Kubernetes `yaml:"kubernetes"`
	limiter      *rate.Limiter
}

type GitHub struct {
	Repository   string `yaml:"repository"`
	RepositoryID string `yaml:"repositoryId"`
	Ref          string `yaml:"ref"`
	Workflow     string `yaml:"workflow"`
	Event        string `yaml:"event"`
}

type Kubernetes struct {
	Namespace      string `yaml:"namespace"`
	ServiceAccount string `yaml:"serviceAccount"`
}

func (k Kubernetes) username() string {
	return "system:serviceaccount:" + k.Namespace + ":" + k.ServiceAccount
}

var (
	namePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	channelPattern  = regexp.MustCompile(`^[CG][A-Z0-9]{8,}$`)
	idPattern       = regexp.MustCompile(`^[1-9][0-9]*$`)
	repoPattern     = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$`)
	workflowPattern = regexp.MustCompile(`^\.github/workflows/[^/@]+\.ya?ml$`)
)

func Load(r io.Reader) (*Config, error) {
	d := yaml.NewDecoder(r)
	d.KnownFields(true)
	var c Config
	if err := d.Decode(&c); err != nil {
		return nil, err
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected a single YAML document")
	}
	if c.Grants == nil {
		return nil, errors.New("grants required")
	}
	return validate(&c)
}

func validate(c *Config) (*Config, error) {
	if strings.TrimSpace(c.Audience) == "" {
		return nil, errors.New("audience required")
	}
	seen := map[string]bool{}
	for i := range c.Grants {
		g := &c.Grants[i]
		if !namePattern.MatchString(g.Name) || seen[g.Name] {
			return nil, fmt.Errorf("invalid or duplicate grant at index %d", i)
		}
		seen[g.Name] = true
		if !channelPattern.MatchString(g.Channel) || strings.TrimSpace(g.Display) == "" || len([]rune(g.Display)) > 100 || strings.IndexFunc(g.Display, unicode.IsControl) >= 0 || g.PerMinute < 1 || g.PerMinute > 60 {
			return nil, fmt.Errorf("%s: invalid channel, display or perMinute", g.Name)
		}
		if g.AllowReplies && g.PerMinute != 60 {
			return nil, fmt.Errorf("%s: threaded delivery requires perMinute 60", g.Name)
		}
		if (g.GitHub == nil) == (g.Kubernetes == nil) {
			return nil, fmt.Errorf("%s: specify exactly one identity", g.Name)
		}
		if h := g.GitHub; h != nil {
			if !repoPattern.MatchString(h.Repository) || !idPattern.MatchString(h.RepositoryID) || !strings.HasPrefix(h.Ref, "refs/") || !workflowPattern.MatchString(h.Workflow) || h.Event == "" {
				return nil, fmt.Errorf("%s: invalid GitHub identity", g.Name)
			}
		}
		if k := g.Kubernetes; k != nil {
			if !namePattern.MatchString(k.Namespace) || k.ServiceAccount == "" || strings.Contains(k.ServiceAccount, ":") {
				return nil, fmt.Errorf("%s: invalid service account", g.Name)
			}
		}
		// Smooth bursts to at most one request per second at the default Slack tier.
		g.limiter = rate.NewLimiter(rate.Every(time.Minute/time.Duration(g.PerMinute)), 1)
	}
	return c, nil
}
