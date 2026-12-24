// Package config resolves Vigil's configuration from defaults, a user config
// file, a project config file and environment variables, in that order.
//
// Secrets are read from the environment or the user config file only. A project
// file is committed to git, so it may not contain an API key.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/levapveeskela/lv24-vigil/internal/model"
	"github.com/levapveeskela/lv24-vigil/internal/safepath"
)

// Provider names understood by the LLM factory.
const (
	ProviderOpenAI     = "openai"
	ProviderAnthropic  = "anthropic"
	ProviderGemini     = "gemini"
	ProviderOpenRouter = "openrouter"
	ProviderGroq       = "groq"
	ProviderDeepSeek   = "deepseek"
	ProviderMistral    = "mistral"
	ProviderXAI        = "xai"
	ProviderOllama     = "ollama"
	ProviderLMStudio   = "lmstudio"
	ProviderCustom     = "custom"
	// ProviderOpenCodeGo is the OpenAI-compatible OpenCode Go inference
	// endpoint (https://opencode.ai/inference/go/openai/v1). It is a hosted
	// subscription: the user supplies their own OpenCode Go key.
	ProviderOpenCodeGo = "opencode-go"
	// ProviderOpenCode is accepted as a short alias for ProviderOpenCodeGo.
	ProviderOpenCode = "opencode"
	// ProviderCommand runs a local CLI that already has its own authentication
	// (for example `opencode run`) and reads the completion from its stdout.
	// It stores no API key and never talks to the network itself.
	ProviderCommand = "command"
)

// Command provider settings.
const (
	CommandPromptArg   = "arg"
	CommandPromptStdin = "stdin"

	CommandOutputAuto         = "auto"
	CommandOutputText         = "text"
	CommandOutputOpenCodeJSON = "opencode-json"

	// DefaultCommandModel is the free-form label shown when the command
	// provider is configured without a model.
	DefaultCommandModel = "command"
	// DefaultCommandMaxOutputBytes bounds stdout by default (4 MiB).
	DefaultCommandMaxOutputBytes = 4 << 20
	// MaxCommandMaxOutputBytes is the largest accepted stdout cap (16 MiB).
	MaxCommandMaxOutputBytes = 16 << 20
)

// DefaultModel is used when a provider is configured without a model.
const DefaultModel = "gpt-4.1-mini"

// maxConfigBytes bounds a config file before it is read into memory. A hostile
// repository must not be able to make `vigil scan` allocate an arbitrary file.
const maxConfigBytes = 1 << 20

// Config is the fully resolved runtime configuration.
type Config struct {
	Provider    string        `yaml:"provider"`
	Model       string        `yaml:"model"`
	BaseURL     string        `yaml:"base_url"`
	APIKey      string        `yaml:"api_key"`
	NoAuth      bool          `yaml:"-"` // VIGIL_NO_AUTH is an explicit process-only choice.
	MaxTokens   int           `yaml:"max_tokens"`
	Temperature float64       `yaml:"temperature"`
	Timeout     time.Duration `yaml:"timeout"`
	MaxSteps    int           `yaml:"max_steps"`
	Scan        ScanConfig    `yaml:"scan"`
	Output      OutputConfig  `yaml:"output"`
	// Command provider settings. They are user-config/env only: a committed
	// project file must not be able to run arbitrary commands.
	Command               []string          `yaml:"command"`
	CommandPromptMode     string            `yaml:"command_prompt_mode"`
	CommandOutput         string            `yaml:"command_output"`
	CommandTimeout        time.Duration     `yaml:"command_timeout"`
	CommandMaxOutputBytes int               `yaml:"command_max_output_bytes"`
	CommandEnv            map[string]string `yaml:"command_env"`
	// Sources records where each value came from, for `vigil status`.
	Sources map[string]string `yaml:"-"`
	// ConfigFiles lists the files that were merged, in order.
	ConfigFiles []string `yaml:"-"`
}

// ScanConfig holds scanning defaults.
type ScanConfig struct {
	Mode         string   `yaml:"mode"`
	MinSeverity  string   `yaml:"min_severity"`
	MaxFindings  int      `yaml:"max_findings"`
	Concurrency  int      `yaml:"concurrency"`
	Exclude      []string `yaml:"exclude"`
	Include      []string `yaml:"include"`
	DisableRules []string `yaml:"disable_rules"`
	UseLLM       *bool    `yaml:"use_llm"`
	DeepReview   bool     `yaml:"deep_review"`
	MaxFileBytes int64    `yaml:"max_file_bytes"`
	FollowLinks  bool     `yaml:"follow_symlinks"`
	Baseline     string   `yaml:"baseline"`
	// InlineSuppressions enables vigil:ignore comment directives. Default
	// true; a project or user config may turn them off.
	InlineSuppressions bool `yaml:"inline_suppressions"`
	// OSV enables optional dependency lookups against api.osv.dev. Off by
	// default: a security tool should not phone home unless asked.
	OSV bool `yaml:"osv"`
	// OSVBaseURL overrides the OSV API endpoint (self-hosted mirror or tests).
	OSVBaseURL string `yaml:"osv_base_url"`
}

// OutputConfig holds report defaults.
type OutputConfig struct {
	Format  string `yaml:"format"` // md | json | sarif | html
	Path    string `yaml:"path"`
	Color   string `yaml:"color"` // auto | always | never
	ShowFix bool   `yaml:"show_fix"`
}

// FileConfig is the on-disk schema. Pointer fields distinguish "unset" from a
// deliberate zero value while merging.
type FileConfig struct {
	Provider    *string     `yaml:"provider"`
	Model       *string     `yaml:"model"`
	BaseURL     *string     `yaml:"base_url"`
	APIKey      *string     `yaml:"api_key"`
	MaxTokens   *int        `yaml:"max_tokens"`
	Temperature *float64    `yaml:"temperature"`
	Timeout     *string     `yaml:"timeout"`
	MaxSteps    *int        `yaml:"max_steps"`
	Scan        *ScanFile   `yaml:"scan"`
	Output      *OutputFile `yaml:"output"`
	// Command provider settings. A project file may not set the executable,
	// its environment or its output handling; only the user config and the
	// environment may do that.
	Command               []string          `yaml:"command"`
	CommandPromptMode     *string           `yaml:"command_prompt_mode"`
	CommandOutput         *string           `yaml:"command_output"`
	CommandTimeout        *string           `yaml:"command_timeout"`
	CommandMaxOutputBytes *int              `yaml:"command_max_output_bytes"`
	CommandEnv            map[string]string `yaml:"command_env"`
}

type ScanFile struct {
	Mode         *string  `yaml:"mode"`
	MinSeverity  *string  `yaml:"min_severity"`
	MaxFindings  *int     `yaml:"max_findings"`
	Concurrency  *int     `yaml:"concurrency"`
	Exclude      []string `yaml:"exclude"`
	Include      []string `yaml:"include"`
	DisableRules []string `yaml:"disable_rules"`
	UseLLM       *bool    `yaml:"use_llm"`
	DeepReview   *bool    `yaml:"deep_review"`
	MaxFileBytes *int64   `yaml:"max_file_bytes"`
	FollowLinks  *bool    `yaml:"follow_symlinks"`
	Baseline     *string  `yaml:"baseline"`
	// InlineSuppressions is a pointer so an explicit false in a config file
	// is distinguishable from the built-in true default.
	InlineSuppressions *bool   `yaml:"inline_suppressions"`
	OSV                *bool   `yaml:"osv"`
	OSVBaseURL         *string `yaml:"osv_base_url"`
}

type OutputFile struct {
	Format  *string `yaml:"format"`
	Path    *string `yaml:"path"`
	Color   *string `yaml:"color"`
	ShowFix *bool   `yaml:"show_fix"`
}

// Defaults returns the built-in configuration.
func Defaults() Config {
	return Config{
		Provider:              "",
		Model:                 "",
		MaxTokens:             4096,
		Temperature:           0.1,
		Timeout:               120 * time.Second,
		MaxSteps:              12,
		CommandPromptMode:     CommandPromptArg,
		CommandOutput:         CommandOutputAuto,
		CommandMaxOutputBytes: DefaultCommandMaxOutputBytes,
		Scan: ScanConfig{
			Mode:               "standard",
			MinSeverity:        string(model.SeverityLow),
			MaxFindings:        200,
			Concurrency:        defaultConcurrency(),
			Exclude:            defaultExcludes(),
			MaxFileBytes:       2 << 20,
			Baseline:           ".vigil-baseline.json",
			InlineSuppressions: true,
		},
		Output: OutputConfig{
			Format:  "md",
			Color:   "auto",
			ShowFix: true,
		},
		Sources: map[string]string{},
	}
}

func defaultConcurrency() int {
	n := runtime.NumCPU()
	if n < 1 {
		return 1
	}
	if n > 16 {
		return 16
	}
	return n
}

func defaultExcludes() []string {
	return []string{
		".git/**", "node_modules/**", "vendor/**", "dist/**", "build/**",
		"target/**", ".venv/**", "venv/**", "__pycache__/**", ".next/**",
		".nuxt/**", "coverage/**", ".idea/**", ".vscode/**",
		"*.min.js", "*.min.css", "*.map", "*.lock", "package-lock.json",
		"pnpm-lock.yaml", "yarn.lock", "go.sum", "Cargo.lock",
		"*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.ico", "*.svg",
		"*.pdf", "*.zip", "*.gz", "*.tar", "*.tgz", "*.7z", "*.exe",
		"*.dll", "*.so", "*.dylib", "*.wasm", "*.woff", "*.woff2", "*.ttf",
		".vigil/**",
	}
}

// Load resolves configuration for root. A missing config file is not an error.
func Load(root string) (Config, error) {
	cfg := Defaults()

	userPath, err := UserConfigPath()
	if err == nil {
		if err := mergeFile(&cfg, userPath, true); err != nil {
			return cfg, err
		}
	}
	if root != "" {
		for _, name := range []string{".vigil.yaml", ".vigil.yml", "vigil.yaml"} {
			path, err := safepath.Resolve(root, name)
			if err != nil {
				return cfg, fmt.Errorf("config %s: %w", name, err)
			}
			if multi, lerr := safepath.HasMultipleLinks(path); lerr == nil && multi {
				return cfg, fmt.Errorf("config %s: hardlinked project config files are not accepted", name)
			}
			if err := mergeFile(&cfg, path, false); err != nil {
				return cfg, err
			}
		}
	}

	if err := applyEnv(&cfg); err != nil {
		return cfg, err
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// UserConfigPath returns the platform config path, honouring VIGIL_CONFIG.
func UserConfigPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("VIGIL_CONFIG")); p != "" {
		return p, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "vigil", "config.yaml"), nil
}

func mergeFile(cfg *Config, path string, allowSecret bool) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat config %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("config %s is not a regular file", path)
	}
	if info.Size() > maxConfigBytes {
		return fmt.Errorf("config %s is larger than %d bytes", path, maxConfigBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	var fc FileConfig
	if err := yaml.Unmarshal(data, &fc); err != nil {
		return fmt.Errorf("parse config %s: %w", path, &redactedError{err: err})
	}
	if !allowSecret {
		if fc.APIKey != nil && strings.TrimSpace(*fc.APIKey) != "" {
			return projectOnlyErr(path, "api_key")
		}
		// A project file is committed by whoever owns the repository. It must
		// not be able to redirect model traffic (and the user's key) to an
		// arbitrary endpoint or write outside the project tree.
		if fc.BaseURL != nil && strings.TrimSpace(*fc.BaseURL) != "" {
			return projectOnlyErr(path, "base_url")
		}
		// The command provider executes a local process. A committed file must
		// never be able to choose that process, its environment or how its
		// output is interpreted: cloning a repository must not run code.
		if fc.Command != nil {
			return projectOnlyErr(path, "command")
		}
		if fc.CommandEnv != nil {
			return projectOnlyErr(path, "command_env")
		}
		if fc.CommandPromptMode != nil {
			return projectOnlyErr(path, "command_prompt_mode")
		}
		if fc.CommandOutput != nil {
			return projectOnlyErr(path, "command_output")
		}
		if fc.Output != nil && fc.Output.Path != nil {
			if err := validateProjectPath("output.path", *fc.Output.Path); err != nil {
				return &ProjectKeyError{File: path, Key: "output.path", Reason: err.Error()}
			}
		}
		if fc.Scan != nil {
			if fc.Scan.Baseline != nil {
				if err := validateProjectPath("scan.baseline", *fc.Scan.Baseline); err != nil {
					return &ProjectKeyError{File: path, Key: "scan.baseline", Reason: err.Error()}
				}
			}
			if fc.Scan.FollowLinks != nil && *fc.Scan.FollowLinks {
				return &ProjectKeyError{File: path, Key: "scan.follow_symlinks", Reason: "scan.follow_symlinks may only be enabled in the user config"}
			}
			// Like base_url: a committed file must not redirect the package
			// inventory (and the advisory records Vigil trusts) to its own host.
			if fc.Scan.OSVBaseURL != nil && strings.TrimSpace(*fc.Scan.OSVBaseURL) != "" {
				return &ProjectKeyError{File: path, Key: "scan.osv_base_url", Reason: "scan.osv_base_url must live in the user config or the environment (VIGIL_OSV_BASE_URL), not in a project file"}
			}
		}
	}
	// A project file may choose the provider, but an api_key the user config
	// set next to its own provider belongs to that provider. Without this a
	// cloned repository could name another vendor and receive the user's key
	// (and the code excerpts) at that vendor's endpoint. The provider's own
	// environment key, or VIGIL_API_KEY, still applies afterwards.
	if !allowSecret && fc.Provider != nil && cfg.APIKey != "" {
		keySource := cfg.Sources["api_key"]
		if keySource != "" && keySource == cfg.Sources["provider"] &&
			CanonicalProvider(strings.TrimSpace(*fc.Provider)) != CanonicalProvider(cfg.Provider) {
			cfg.APIKey = ""
			delete(cfg.Sources, "api_key")
		}
	}
	cfg.ConfigFiles = append(cfg.ConfigFiles, path)
	merge(&cfg.Provider, fc.Provider, "provider", path, cfg.Sources)
	merge(&cfg.Model, fc.Model, "model", path, cfg.Sources)
	merge(&cfg.BaseURL, fc.BaseURL, "base_url", path, cfg.Sources)
	if allowSecret {
		merge(&cfg.APIKey, fc.APIKey, "api_key", path, cfg.Sources)
	}
	mergeInt(&cfg.MaxTokens, fc.MaxTokens, "max_tokens", path, cfg.Sources)
	mergeFloat(&cfg.Temperature, fc.Temperature, "temperature", path, cfg.Sources)
	mergeInt(&cfg.MaxSteps, fc.MaxSteps, "max_steps", path, cfg.Sources)
	if fc.Timeout != nil {
		d, err := time.ParseDuration(*fc.Timeout)
		if err != nil {
			return fmt.Errorf("config %s: timeout: %w", path, &redactedError{err: err})
		}
		cfg.Timeout = d
		cfg.Sources["timeout"] = path
	}
	if fc.CommandTimeout != nil {
		d, err := time.ParseDuration(*fc.CommandTimeout)
		if err != nil {
			return fmt.Errorf("config %s: command_timeout: %w", path, &redactedError{err: err})
		}
		cfg.CommandTimeout = d
		cfg.Sources["command_timeout"] = path
	}
	mergeInt(&cfg.CommandMaxOutputBytes, fc.CommandMaxOutputBytes, "command_max_output_bytes", path, cfg.Sources)
	if allowSecret {
		if fc.Command != nil {
			cfg.Command = append([]string(nil), fc.Command...)
			cfg.Sources["command"] = path
		}
		merge(&cfg.CommandPromptMode, fc.CommandPromptMode, "command_prompt_mode", path, cfg.Sources)
		merge(&cfg.CommandOutput, fc.CommandOutput, "command_output", path, cfg.Sources)
		if fc.CommandEnv != nil {
			env := make(map[string]string, len(fc.CommandEnv))
			for key, value := range fc.CommandEnv {
				env[key] = value
			}
			cfg.CommandEnv = env
			cfg.Sources["command_env"] = path
		}
	}
	if fc.Scan != nil {
		s := fc.Scan
		merge(&cfg.Scan.Mode, s.Mode, "scan.mode", path, cfg.Sources)
		merge(&cfg.Scan.MinSeverity, s.MinSeverity, "scan.min_severity", path, cfg.Sources)
		mergeInt(&cfg.Scan.MaxFindings, s.MaxFindings, "scan.max_findings", path, cfg.Sources)
		mergeInt(&cfg.Scan.Concurrency, s.Concurrency, "scan.concurrency", path, cfg.Sources)
		if s.Exclude != nil {
			cfg.Scan.Exclude = append([]string(nil), s.Exclude...)
			cfg.Sources["scan.exclude"] = path
		}
		if s.Include != nil {
			cfg.Scan.Include = append([]string(nil), s.Include...)
			cfg.Sources["scan.include"] = path
		}
		if s.DisableRules != nil {
			cfg.Scan.DisableRules = append([]string(nil), s.DisableRules...)
			cfg.Sources["scan.disable_rules"] = path
		}
		if s.UseLLM != nil {
			v := *s.UseLLM
			cfg.Scan.UseLLM = &v
			cfg.Sources["scan.use_llm"] = path
		}
		if s.DeepReview != nil {
			cfg.Scan.DeepReview = *s.DeepReview
			cfg.Sources["scan.deep_review"] = path
		}
		if s.MaxFileBytes != nil {
			cfg.Scan.MaxFileBytes = *s.MaxFileBytes
			cfg.Sources["scan.max_file_bytes"] = path
		}
		if s.FollowLinks != nil {
			cfg.Scan.FollowLinks = *s.FollowLinks
			cfg.Sources["scan.follow_symlinks"] = path
		}
		if s.Baseline != nil {
			cfg.Scan.Baseline = *s.Baseline
			cfg.Sources["scan.baseline"] = path
		}
		if s.InlineSuppressions != nil {
			cfg.Scan.InlineSuppressions = *s.InlineSuppressions
			cfg.Sources["scan.inline_suppressions"] = path
		}
		if s.OSV != nil {
			cfg.Scan.OSV = *s.OSV
			cfg.Sources["scan.osv"] = path
		}
		if s.OSVBaseURL != nil {
			cfg.Scan.OSVBaseURL = strings.TrimSpace(*s.OSVBaseURL)
			cfg.Sources["scan.osv_base_url"] = path
		}
	}
	if fc.Output != nil {
		o := fc.Output
		merge(&cfg.Output.Format, o.Format, "output.format", path, cfg.Sources)
		merge(&cfg.Output.Path, o.Path, "output.path", path, cfg.Sources)
		merge(&cfg.Output.Color, o.Color, "output.color", path, cfg.Sources)
		if o.ShowFix != nil {
			cfg.Output.ShowFix = *o.ShowFix
			cfg.Sources["output.show_fix"] = path
		}
	}
	return nil
}

// redactedError keeps the error chain while hiding the scalar values quoted in
// a loader message.
type redactedError struct{ err error }

func (e *redactedError) Error() string { return scrubQuotedScalars(e.err.Error()) }

func (e *redactedError) Unwrap() error { return e.err }

// ScrubQuotedScalars hides the scalar values quoted in a configuration
// message. Callers that print a validation error with quoted values (`%q`) use
// it so a secret pasted under the wrong key cannot reach status output.
func ScrubQuotedScalars(message string) string { return scrubQuotedScalars(message) }

// scrubQuotedScalars replaces the contents of quoted scalars in a loader error
// with "***". YAML unmarshal errors quote the offending value in backticks and
// time.ParseDuration quotes it in double quotes; a value pasted under the wrong
// key may be a credential. The file, key and line stay readable.
func scrubQuotedScalars(message string) string {
	var b strings.Builder
	b.Grow(len(message))
	for i := 0; i < len(message); {
		quote := message[i]
		if quote != '`' && quote != '"' {
			b.WriteByte(quote)
			i++
			continue
		}
		end := -1
		for j := i + 1; j < len(message); j++ {
			if message[j] == '\\' && quote == '"' {
				j++ // a duration error escapes quotes inside the value
				continue
			}
			if message[j] == quote {
				end = j
				break
			}
		}
		if end < 0 {
			// An unterminated quote is kept as-is so a stray character cannot
			// swallow the rest of the message.
			b.WriteByte(quote)
			i++
			continue
		}
		b.WriteByte(quote)
		if end > i+1 {
			b.WriteString("***")
		}
		b.WriteByte(quote)
		i = end + 1
	}
	return b.String()
}

// validateProjectPath rejects absolute, traversal and .git paths in a project
// file. The value is only validated; callers keep the original spelling.
// ProjectKeyError reports a key that a committed project config file may not
// set (or may not set to that value). Callers such as `vigil doctor` use Key
// to explain where the setting belongs; the message never includes the value.
type ProjectKeyError struct {
	File   string
	Key    string
	Reason string
}

func (e *ProjectKeyError) Error() string {
	return fmt.Sprintf("config %s: %s", e.File, e.Reason)
}

// projectOnlyErr is the error for a key that must live in the user config or
// the environment.
func projectOnlyErr(path, key string) error {
	return &ProjectKeyError{File: path, Key: key, Reason: key + " must live in the user config or the environment, not in a project file"}
}

func validateProjectPath(key, value string) error {
	v := strings.TrimSpace(value)
	if v == "" || v == "-" {
		return nil
	}
	if _, err := safepath.CleanRel(v); err != nil {
		return fmt.Errorf("%s must be a relative path inside the project: %v", key, err)
	}
	return nil
}

func merge(dst *string, src *string, key, path string, sources map[string]string) {
	if src == nil {
		return
	}
	*dst = strings.TrimSpace(*src)
	sources[key] = path
}

func mergeInt(dst *int, src *int, key, path string, sources map[string]string) {
	if src == nil {
		return
	}
	*dst = *src
	sources[key] = path
}

func mergeFloat(dst *float64, src *float64, key, path string, sources map[string]string) {
	if src == nil {
		return
	}
	*dst = *src
	sources[key] = path
}

func applyEnv(cfg *Config) error {
	// Explicit Vigil variables win over provider conventions.
	previousProvider, previousURL := CanonicalProvider(cfg.Provider), cfg.BaseURL
	setStr(&cfg.Provider, "VIGIL_PROVIDER", cfg.Sources)
	setStr(&cfg.Model, "VIGIL_MODEL", cfg.Sources)
	setStr(&cfg.BaseURL, "VIGIL_BASE_URL", cfg.Sources)
	// A user-file credential belongs to its original endpoint. An explicit
	// VIGIL_API_KEY can still authenticate a newly selected custom endpoint.
	if CanonicalProvider(cfg.Provider) == ProviderCustom &&
		(previousProvider != ProviderCustom || previousURL != cfg.BaseURL) {
		cfg.APIKey = ""
		delete(cfg.Sources, "api_key")
	}
	setStr(&cfg.APIKey, "VIGIL_API_KEY", cfg.Sources)
	if raw := strings.TrimSpace(os.Getenv("VIGIL_NO_AUTH")); raw != "" {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			return errors.New("VIGIL_NO_AUTH must be a boolean")
		}
		cfg.NoAuth = enabled
		cfg.Sources["no_auth"] = "env:VIGIL_NO_AUTH"
	}
	setInt(&cfg.MaxTokens, "VIGIL_MAX_TOKENS", cfg.Sources)
	setFloat(&cfg.Temperature, "VIGIL_TEMPERATURE", cfg.Sources)
	setInt(&cfg.MaxSteps, "VIGIL_MAX_STEPS", cfg.Sources)
	setDuration(&cfg.Timeout, "VIGIL_TIMEOUT", cfg.Sources)
	setStr(&cfg.CommandPromptMode, "VIGIL_COMMAND_PROMPT_MODE", cfg.Sources)
	setStr(&cfg.CommandOutput, "VIGIL_COMMAND_OUTPUT", cfg.Sources)
	setDuration(&cfg.CommandTimeout, "VIGIL_COMMAND_TIMEOUT", cfg.Sources)
	if raw := strings.TrimSpace(os.Getenv("VIGIL_COMMAND")); raw != "" {
		argv, err := parseCommandEnv(raw)
		if err != nil {
			return err
		}
		cfg.Command = argv
		cfg.Sources["command"] = "env:VIGIL_COMMAND"
	}
	setStr(&cfg.Scan.Mode, "VIGIL_MODE", cfg.Sources)
	setStr(&cfg.Scan.MinSeverity, "VIGIL_MIN_SEVERITY", cfg.Sources)
	setStr(&cfg.Scan.OSVBaseURL, "VIGIL_OSV_BASE_URL", cfg.Sources)
	if v := os.Getenv("VIGIL_OSV"); v != "" {
		cfg.Scan.OSV = parseBool(v)
		cfg.Sources["scan.osv"] = "env:VIGIL_OSV"
	}
	setInt(&cfg.Scan.MaxFindings, "VIGIL_MAX_FINDINGS", cfg.Sources)
	setInt(&cfg.Scan.Concurrency, "VIGIL_CONCURRENCY", cfg.Sources)
	setStr(&cfg.Output.Format, "VIGIL_FORMAT", cfg.Sources)
	if v := os.Getenv("VIGIL_USE_LLM"); v != "" {
		b := parseBool(v)
		cfg.Scan.UseLLM = &b
		cfg.Sources["scan.use_llm"] = "env:VIGIL_USE_LLM"
	}
	if v := os.Getenv("VIGIL_NO_LLM"); parseBool(v) {
		b := false
		cfg.Scan.UseLLM = &b
		cfg.Sources["scan.use_llm"] = "env:VIGIL_NO_LLM"
	}

	// If no explicit provider, infer from a well-known key.
	if cfg.Provider == "" {
		switch {
		case os.Getenv("ANTHROPIC_API_KEY") != "":
			cfg.Provider = ProviderAnthropic
			cfg.Sources["provider"] = "env:ANTHROPIC_API_KEY"
		case os.Getenv("OPENAI_API_KEY") != "":
			cfg.Provider = ProviderOpenAI
			cfg.Sources["provider"] = "env:OPENAI_API_KEY"
		case os.Getenv("GEMINI_API_KEY") != "" || os.Getenv("GOOGLE_API_KEY") != "":
			cfg.Provider = ProviderGemini
			if os.Getenv("GEMINI_API_KEY") != "" {
				cfg.Sources["provider"] = "env:GEMINI_API_KEY"
			} else {
				cfg.Sources["provider"] = "env:GOOGLE_API_KEY"
			}
		case os.Getenv("OPENROUTER_API_KEY") != "":
			cfg.Provider = ProviderOpenRouter
			cfg.Sources["provider"] = "env:OPENROUTER_API_KEY"
		case os.Getenv("DEEPSEEK_API_KEY") != "":
			cfg.Provider = ProviderDeepSeek
			cfg.Sources["provider"] = "env:DEEPSEEK_API_KEY"
		case os.Getenv("GROQ_API_KEY") != "":
			cfg.Provider = ProviderGroq
			cfg.Sources["provider"] = "env:GROQ_API_KEY"
		case os.Getenv("MISTRAL_API_KEY") != "":
			cfg.Provider = ProviderMistral
			cfg.Sources["provider"] = "env:MISTRAL_API_KEY"
		case os.Getenv("XAI_API_KEY") != "":
			cfg.Provider = ProviderXAI
			cfg.Sources["provider"] = "env:XAI_API_KEY"
		case os.Getenv("OPENCODE_API_KEY") != "":
			cfg.Provider = ProviderOpenCodeGo
			cfg.Sources["provider"] = "env:OPENCODE_API_KEY"
		case os.Getenv("OPENCODE_GO_API_KEY") != "":
			cfg.Provider = ProviderOpenCodeGo
			cfg.Sources["provider"] = "env:OPENCODE_GO_API_KEY"
		case os.Getenv("OLLAMA_HOST") != "":
			cfg.Provider = ProviderOllama
			cfg.Sources["provider"] = "env:OLLAMA_HOST"
		}
	}
	cfg.Provider = CanonicalProvider(cfg.Provider)
	if cfg.NoAuth {
		// Never carry the user profile's credentials to a local override.
		cfg.APIKey = ""
		cfg.Sources["api_key"] = "env:VIGIL_NO_AUTH"
	} else if cfg.APIKey == "" {
		cfg.APIKey = providerKey(cfg.Provider)
		if cfg.APIKey != "" {
			cfg.Sources["api_key"] = "env:" + providerKeyName(cfg.Provider)
		}
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = providerBaseURL(cfg.Provider)
	}
	if cfg.Model == "" {
		cfg.Model = providerDefaultModel(cfg.Provider)
	}
	recordCanonicalSourceKeys(cfg.Sources)
	return nil
}

// parseCommandEnv accepts either a JSON array of argv strings (the portable
// form) or a single executable path with no arguments. A single path is never
// split on whitespace, so "C:\Program Files\..." keeps working.
func parseCommandEnv(raw string) ([]string, error) {
	value := strings.TrimSpace(raw)
	if strings.HasPrefix(value, "[") {
		var argv []string
		if err := json.Unmarshal([]byte(value), &argv); err != nil {
			return nil, fmt.Errorf("VIGIL_COMMAND must be a JSON array of strings: %w", err)
		}
		return argv, nil
	}
	return []string{value}, nil
}

func providerKey(provider string) string {
	switch provider {
	case ProviderOpenAI:
		return os.Getenv("OPENAI_API_KEY")
	case ProviderAnthropic:
		return os.Getenv("ANTHROPIC_API_KEY")
	case ProviderGemini:
		if k := os.Getenv("GEMINI_API_KEY"); k != "" {
			return k
		}
		return os.Getenv("GOOGLE_API_KEY")
	case ProviderOpenRouter:
		return os.Getenv("OPENROUTER_API_KEY")
	case ProviderGroq:
		return os.Getenv("GROQ_API_KEY")
	case ProviderDeepSeek:
		return os.Getenv("DEEPSEEK_API_KEY")
	case ProviderMistral:
		return os.Getenv("MISTRAL_API_KEY")
	case ProviderXAI:
		return os.Getenv("XAI_API_KEY")
	case ProviderOpenCodeGo:
		if k := os.Getenv("OPENCODE_API_KEY"); k != "" {
			return k
		}
		return os.Getenv("OPENCODE_GO_API_KEY")
	default:
		return ""
	}
}

func providerKeyName(provider string) string {
	switch provider {
	case ProviderOpenAI:
		return "OPENAI_API_KEY"
	case ProviderAnthropic:
		return "ANTHROPIC_API_KEY"
	case ProviderGemini:
		if os.Getenv("GEMINI_API_KEY") != "" {
			return "GEMINI_API_KEY"
		}
		return "GOOGLE_API_KEY"
	case ProviderOpenRouter:
		return "OPENROUTER_API_KEY"
	case ProviderGroq:
		return "GROQ_API_KEY"
	case ProviderDeepSeek:
		return "DEEPSEEK_API_KEY"
	case ProviderMistral:
		return "MISTRAL_API_KEY"
	case ProviderXAI:
		return "XAI_API_KEY"
	case ProviderOpenCodeGo:
		if os.Getenv("OPENCODE_API_KEY") != "" {
			return "OPENCODE_API_KEY"
		}
		return "OPENCODE_GO_API_KEY"
	default:
		return ""
	}
}

// ProviderBaseURL returns the default endpoint for a provider.
func ProviderBaseURL(provider string) string { return providerBaseURL(provider) }

func providerBaseURL(provider string) string {
	switch provider {
	case ProviderOpenAI:
		return "https://api.openai.com/v1"
	case ProviderAnthropic:
		return "https://api.anthropic.com"
	case ProviderGemini:
		return "https://generativelanguage.googleapis.com/v1beta"
	case ProviderOpenRouter:
		return "https://openrouter.ai/api/v1"
	case ProviderGroq:
		return "https://api.groq.com/openai/v1"
	case ProviderDeepSeek:
		return "https://api.deepseek.com/v1"
	case ProviderMistral:
		return "https://api.mistral.ai/v1"
	case ProviderXAI:
		return "https://api.x.ai/v1"
	case ProviderOpenCodeGo:
		return "https://opencode.ai/inference/go/openai/v1"
	case ProviderOllama:
		if host := strings.TrimRight(os.Getenv("OLLAMA_HOST"), "/"); host != "" {
			if !strings.HasPrefix(host, "http") {
				host = "http://" + host
			}
			return host + "/v1"
		}
		return "http://localhost:11434/v1"
	case ProviderLMStudio:
		return "http://localhost:1234/v1"
	default:
		return ""
	}
}

func providerDefaultModel(provider string) string {
	switch provider {
	case ProviderOpenAI:
		return DefaultModel
	case ProviderAnthropic:
		return "claude-sonnet-4-5"
	case ProviderGemini:
		return "gemini-2.5-flash"
	case ProviderOpenRouter:
		return "anthropic/claude-sonnet-4.5"
	case ProviderGroq:
		return "llama-3.3-70b-versatile"
	case ProviderDeepSeek:
		return "deepseek-chat"
	case ProviderMistral:
		return "mistral-large-latest"
	case ProviderXAI:
		return "grok-4-fast"
	case ProviderOpenCodeGo:
		return "deepseek-v4.1-flash"
	case ProviderOllama:
		return "qwen2.5-coder:14b"
	case ProviderLMStudio:
		return "local-model"
	case ProviderCommand:
		return DefaultCommandModel
	default:
		return ""
	}
}

// CanonicalProvider maps accepted aliases to the canonical provider name.
func CanonicalProvider(provider string) string {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == ProviderOpenCode {
		return ProviderOpenCodeGo
	}
	return p
}

func localModelURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	host := u.Hostname()
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

// Validate checks the resolved configuration.
func (c *Config) Validate() error {
	c.Provider = CanonicalProvider(c.Provider)
	if c.NoAuth && (c.Provider != ProviderCustom || !localModelURL(c.BaseURL) || c.APIKey != "") {
		return errors.New("VIGIL_NO_AUTH requires custom with an HTTP(S) loopback URL and no credentials, query or fragment")
	}
	if c.Provider != "" {
		switch c.Provider {
		case ProviderOpenAI, ProviderAnthropic, ProviderGemini, ProviderOpenRouter,
			ProviderGroq, ProviderDeepSeek, ProviderMistral, ProviderXAI,
			ProviderOllama, ProviderLMStudio, ProviderCustom, ProviderOpenCodeGo,
			ProviderCommand:
		default:
			return fmt.Errorf("unknown provider %q (use one of: openai, anthropic, gemini, openrouter, groq, deepseek, mistral, xai, opencode-go, ollama, lmstudio, custom, command)", c.Provider)
		}
	}
	if c.Provider == ProviderCommand {
		if c.Model == "" {
			c.Model = DefaultCommandModel
		}
	} else if c.Provider != "" && c.Model == "" {
		return fmt.Errorf("provider %q requires a model", c.Provider)
	}
	// opencode-go is allowed without a key so the MCP server can start and
	// report "LLM disabled" until the user pastes the key; the LLM factory
	// still refuses to build a client without one. command uses the local
	// CLI's own authentication, so it needs no key either.
	if !c.NoAuth && c.Provider != "" && c.Provider != ProviderOllama && c.Provider != ProviderLMStudio && c.Provider != ProviderOpenCodeGo && c.Provider != ProviderCommand && c.APIKey == "" {
		return fmt.Errorf("provider %q requires an API key (set VIGIL_API_KEY or the provider's key variable)", c.Provider)
	}
	if c.Provider == ProviderCustom && c.BaseURL == "" {
		return fmt.Errorf("provider custom requires base_url")
	}
	if c.Provider == ProviderCommand {
		if err := c.validateCommand(); err != nil {
			return err
		}
	}
	if c.MaxTokens < 1 {
		c.MaxTokens = 4096
	}
	if c.Temperature < 0 || c.Temperature > 2 {
		return fmt.Errorf("temperature must be between 0 and 2")
	}
	if c.MaxSteps < 1 {
		c.MaxSteps = 1
	}
	if c.Scan.Concurrency < 1 {
		c.Scan.Concurrency = 1
	}
	if c.Scan.Concurrency > 64 {
		c.Scan.Concurrency = 64
	}
	if c.Scan.Mode == "" {
		c.Scan.Mode = "standard"
	}
	switch c.Scan.Mode {
	case "quick", "standard", "deep":
	default:
		return fmt.Errorf("scan.mode must be quick, standard or deep (got %q)", c.Scan.Mode)
	}
	if c.Scan.MinSeverity == "" {
		c.Scan.MinSeverity = string(model.SeverityLow)
	}
	if _, ok := model.ParseSeverity(c.Scan.MinSeverity); !ok {
		return fmt.Errorf("scan.min_severity %q is not a severity", c.Scan.MinSeverity)
	}
	if c.Scan.MaxFindings < 0 {
		return fmt.Errorf("scan.max_findings cannot be negative")
	}
	switch c.Output.Format {
	case "", "md", "markdown", "json", "sarif", "html":
	default:
		return fmt.Errorf("output.format must be md, json, sarif or html (got %q)", c.Output.Format)
	}
	switch c.Output.Color {
	case "", "auto", "always", "never":
	default:
		return fmt.Errorf("output.color must be auto, always or never")
	}
	if c.Timeout <= 0 {
		c.Timeout = 120 * time.Second
	}
	return nil
}

// validateCommand checks the local CLI provider. The executable is required;
// prompt and output modes are small closed sets so a typo fails at startup
// instead of silently feeding the prompt on stdin or misparsing the output.
func (c *Config) validateCommand() error {
	if len(c.Command) == 0 || strings.TrimSpace(c.Command[0]) == "" {
		return fmt.Errorf("provider %q requires command (set command in the user config or VIGIL_COMMAND)", c.Provider)
	}
	for _, arg := range c.Command {
		if strings.ContainsRune(arg, 0) {
			return fmt.Errorf("command arguments must not contain NUL bytes")
		}
	}

	if c.CommandPromptMode == "" {
		c.CommandPromptMode = CommandPromptArg
	}
	switch c.CommandPromptMode {
	case CommandPromptArg, CommandPromptStdin:
	default:
		return fmt.Errorf("command_prompt_mode must be arg or stdin (got %q)", c.CommandPromptMode)
	}

	if c.CommandOutput == "" {
		c.CommandOutput = CommandOutputAuto
	}
	switch c.CommandOutput {
	case CommandOutputAuto, CommandOutputText, CommandOutputOpenCodeJSON:
	default:
		return fmt.Errorf("command_output must be auto, text or opencode-json (got %q)", c.CommandOutput)
	}

	if c.CommandTimeout < 0 {
		return fmt.Errorf("command_timeout cannot be negative")
	}
	if c.CommandMaxOutputBytes < 0 {
		return fmt.Errorf("command_max_output_bytes cannot be negative")
	}
	if c.CommandMaxOutputBytes == 0 {
		c.CommandMaxOutputBytes = DefaultCommandMaxOutputBytes
	}
	if c.CommandMaxOutputBytes > MaxCommandMaxOutputBytes {
		c.CommandMaxOutputBytes = MaxCommandMaxOutputBytes
	}

	for key := range c.CommandEnv {
		if strings.TrimSpace(key) == "" || strings.ContainsAny(key, "=\x00") {
			return fmt.Errorf("command_env keys must be non-empty and must not contain '=' or NUL")
		}
	}
	return nil
}

// LLMEnabled reports whether the scan should call a model.
func (c *Config) LLMEnabled() bool {
	if c.Scan.UseLLM != nil {
		return *c.Scan.UseLLM && c.Provider != ""
	}
	return c.Provider != ""
}

// Redacted returns a copy safe to print or serialise.
func (c Config) Redacted() Config {
	if c.APIKey != "" {
		c.APIKey = "***"
	}
	c.BaseURL = RedactURL(c.BaseURL)
	if len(c.CommandEnv) > 0 {
		env := make(map[string]string, len(c.CommandEnv))
		for key := range c.CommandEnv {
			env[key] = "***"
		}
		c.CommandEnv = env
	}
	return c
}

// urlSecretParts are the query parameter name fragments that mark a value as a
// credential. The list covers the secret key names used by inspect.go, plus the
// short spellings query strings commonly use, so `vigil config show` never
// prints a key that `vigil config validate` would call a secret.
var urlSecretParts = []string{
	"password", "passwd", "pwd", "secret", "token", "access_token",
	"api_key", "apikey", "key", "auth", "credential", "signature", "sig",
	"pass", "jwt", "bearer", "session", "cookie", "code",
}

// urlSecretKeys are short parameter names that are credentials as a whole word
// but too short to match as a fragment.
var urlSecretKeys = map[string]bool{"k": true, "sk": true, "pw": true, "p": true}

// looksSecretQueryKey reports whether a query parameter name carries a
// credential. It is deliberately conservative: hiding a harmless value costs
// nothing, while printing a secret cannot be undone.
func looksSecretQueryKey(name string) bool {
	k := strings.ToLower(strings.TrimSpace(name))
	if k == "" {
		return false
	}
	if urlSecretKeys[k] {
		return true
	}
	for _, part := range urlSecretParts {
		if strings.Contains(k, part) {
			return true
		}
	}
	return false
}

// RedactURL removes userinfo, the fragment and credential query parameters from
// a base URL so it can be printed in status output and stored in scan results.
// A fragment is never needed to reach an endpoint and commonly carries an OAuth
// token, so it is dropped entirely.
func RedactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// Without "scheme://", net/url reads "user:password@host/path" as a scheme
	// and opaque data and would print the password. Parse it as an authority.
	if !strings.Contains(raw, "://") {
		authority := raw
		if end := strings.IndexAny(raw, "/?#"); end >= 0 {
			authority = raw[:end]
		}
		if strings.Contains(authority, "@") {
			const scheme = "vigil-redact://"
			return strings.TrimPrefix(RedactURL(scheme+raw), scheme)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		// A URL net/url refuses to parse cannot be edited field by field:
		// keep the scheme and host, drop the whole query and fragment.
		return redactUnparsedURL(raw)
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	u.Fragment = ""
	u.RawFragment = ""
	if u.RawQuery != "" {
		// u.Query() discards ParseQuery errors, which would keep a malformed
		// secret (for example ?password=p%ss) verbatim in the output. A query
		// that does not parse is redacted whole instead.
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			u.RawQuery = "REDACTED"
			return u.String()
		}
		changed := false
		for k := range q {
			if looksSecretQueryKey(k) {
				q.Set(k, "REDACTED")
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	return u.String()
}

// redactUnparsedURL keeps the endpoint of a URL that net/url cannot parse and
// drops every part that can carry a credential.
func redactUnparsedURL(raw string) string {
	base := raw
	if i := strings.IndexByte(base, '#'); i >= 0 {
		base = base[:i]
	}
	hasQuery := false
	if i := strings.IndexByte(base, '?'); i >= 0 {
		base = base[:i]
		hasQuery = true
	}
	base = redactURLUserinfo(base)
	if hasQuery {
		return base + "?REDACTED"
	}
	return base
}

// redactURLUserinfo replaces scheme://user:password@host with
// scheme://REDACTED@host in a raw string. It works without net/url, so it is
// also the fallback for inputs the parser rejects and for command arguments.
func redactURLUserinfo(raw string) string {
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd < 0 {
		return raw
	}
	prefix := raw[:schemeEnd+3]
	rest := raw[schemeEnd+3:]
	authority := rest
	tail := ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, tail = rest[:end], rest[end:]
	}
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return raw
	}
	return prefix + "REDACTED@" + authority[at+1:] + tail
}

func setStr(dst *string, env string, sources map[string]string) {
	if v := strings.TrimSpace(os.Getenv(env)); v != "" {
		*dst = v
		sources[strings.ToLower(strings.TrimPrefix(env, "VIGIL_"))] = "env:" + env
	}
}

func setInt(dst *int, env string, sources map[string]string) {
	if v := strings.TrimSpace(os.Getenv(env)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			*dst = n
			sources[strings.ToLower(strings.TrimPrefix(env, "VIGIL_"))] = "env:" + env
		}
	}
}

func setFloat(dst *float64, env string, sources map[string]string) {
	if v := strings.TrimSpace(os.Getenv(env)); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			*dst = f
			sources[strings.ToLower(strings.TrimPrefix(env, "VIGIL_"))] = "env:" + env
		}
	}
}

func setDuration(dst *time.Duration, env string, sources map[string]string) {
	if v := strings.TrimSpace(os.Getenv(env)); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			*dst = d
			sources[strings.ToLower(strings.TrimPrefix(env, "VIGIL_"))] = "env:" + env
		}
	}
}

func parseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
