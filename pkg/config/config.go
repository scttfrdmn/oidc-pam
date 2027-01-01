package config

import (
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config represents the complete configuration for the OIDC PAM broker.
//
// Every key a configuration file may contain is a field below: the loader
// refuses keys it does not read (see unmarshalStrict, #170), so adding a
// section to a shipped config means adding it here too.
type Config struct {
	Server         ServerConfig         `mapstructure:"server"`
	OIDC           OIDCConfig           `mapstructure:"oidc"`
	Authentication AuthenticationConfig `mapstructure:"authentication"`
	Security       SecurityConfig       `mapstructure:"security"`
	Audit          AuditConfig          `mapstructure:"audit"`
}

// ServerConfig contains server-specific configuration
type ServerConfig struct {
	SocketPath  string      `mapstructure:"socket_path"`
	SocketMode  os.FileMode `mapstructure:"socket_mode"`
	SocketGroup string      `mapstructure:"socket_group"`
	// RequirePeerAuth has no effect: the broker serves only root peers and cannot
	// be told otherwise (#154). It is read so that files setting it still load.
	RequirePeerAuth bool          `mapstructure:"require_peer_auth"`
	LogLevel        string        `mapstructure:"log_level"`
	AuditLog        string        `mapstructure:"audit_log"`
	ReadTimeout     time.Duration `mapstructure:"read_timeout"`
	WriteTimeout    time.Duration `mapstructure:"write_timeout"`
	// MetricsAddr is the TCP address on which the /metrics HTTP endpoint is
	// served for Prometheus scraping (e.g. ":9090").  Leave empty to disable.
	MetricsAddr string `mapstructure:"metrics_addr"`
}

// OIDCConfig contains OIDC provider configuration
type OIDCConfig struct {
	Providers []OIDCProvider `mapstructure:"providers"`
}

// OIDCProvider represents a single OIDC provider configuration
type OIDCProvider struct {
	Name              string            `mapstructure:"name"`
	Issuer            string            `mapstructure:"issuer"`
	ClientID          string            `mapstructure:"client_id"`
	ClientSecret      string            `mapstructure:"client_secret"`
	Scopes            []string          `mapstructure:"scopes"`
	DeviceEndpoint    string            `mapstructure:"device_endpoint"`
	TokenEndpoint     string            `mapstructure:"token_endpoint"`
	UserInfoEndpoint  string            `mapstructure:"userinfo_endpoint"`
	JWKSUri           string            `mapstructure:"jwks_uri"`
	SkipDiscovery     bool              `mapstructure:"skip_discovery"`
	CustomEndpoints   map[string]string `mapstructure:"custom_endpoints"`
	UserMapping       UserMapping       `mapstructure:"user_mapping"`
	ResearchPolicies  ResearchPolicies  `mapstructure:"research_policies"`
	Priority          int               `mapstructure:"priority"`
	UserType          string            `mapstructure:"user_type"`
	EnabledForLogin   bool              `mapstructure:"enabled_for_login"`
	VerificationOnly  bool              `mapstructure:"verification_only"`
	RequirePKCE       bool              `mapstructure:"require_pkce"`
	AllowMissingNonce bool              `mapstructure:"allow_missing_nonce"`

	// RequireIDToken refuses a device-grant token response that carries no
	// id_token. The ID token is the only part of that response the broker can
	// check: the signature, the issuer, the audience, the expiry and the nonce it
	// sent are all in there. Without one the identity comes from /userinfo — a
	// JSON body authenticated by nothing but TLS and the bearer token — and no
	// signature, aud or exp check happens at all (#167).
	//
	// A pointer because the default is *on*: nil means required, so a provider
	// whose configuration has never heard of the key still gets verification, in
	// configs built in Go as well as loaded YAML. Read it through IDTokenRequired.
	RequireIDToken *bool `mapstructure:"require_id_token"`
}

// IDTokenRequired reports whether a token response with no id_token must be
// refused for this provider. Unset means required (#167): set
// require_id_token: false only for a provider that genuinely does not issue an ID
// token for the device grant, accepting that its identities are then asserted by
// /userinfo alone.
func (p OIDCProvider) IDTokenRequired() bool {
	return p.RequireIDToken == nil || *p.RequireIDToken
}

// UserMapping defines how to map OIDC claims to user attributes
type UserMapping struct {
	UsernameClaim     string `mapstructure:"username_claim"`
	EmailClaim        string `mapstructure:"email_claim"`
	NameClaim         string `mapstructure:"name_claim"`
	GroupsClaim       string `mapstructure:"groups_claim"`
	RolesClaim        string `mapstructure:"roles_claim"`
	DepartmentClaim   string `mapstructure:"department_claim"`
	OrganizationClaim string `mapstructure:"organization_claim"`
	InstitutionClaim  string `mapstructure:"institution_claim"`
	OrcidClaim        string `mapstructure:"orcid_claim"`
	// StripEmailDomain allows the local part of an email-shaped username claim to
	// bind to a local account: "alice@example.com" may log in as "alice". It is off
	// by default and requires AllowedEmailDomains to be set, because on its own it
	// lets anyone who can choose the local part of their address — a guest identity,
	// a second verified domain, self-service alias editing — pick which local
	// account they bind to. See Broker.verifyIdentityBinding (#159).
	StripEmailDomain bool `mapstructure:"username_claim_strip_domain"`

	// AllowedEmailDomains pins the domains whose local part may be stripped. A
	// claim from any other domain is refused even when StripEmailDomain is set.
	// Required when StripEmailDomain is set; ignored otherwise.
	AllowedEmailDomains []string `mapstructure:"allowed_email_domains"`

	UsernameTemplate    string            `mapstructure:"username_template"`
	DisplayNameTemplate string            `mapstructure:"display_name_template"`
	GroupPrefix         string            `mapstructure:"group_prefix"`
	GroupMappings       map[string]string `mapstructure:"group_mappings"`

	// AllowedGroups and AllowedRoles gate the login: when either is non-empty the
	// identity must hold at least one of the names in it, or the authentication is
	// refused with GROUP_NOT_ALLOWED. Empty means no restriction. Matching is
	// case-insensitive, and both are enforced in addition to — not instead of —
	// authentication.require_groups, which demands *every* group it names.
	//
	// Until #166 these filtered the group and role lists instead of deciding the
	// login, so an identity in none of the allowed groups authenticated with an
	// empty group list. They no longer alter what the session or the audit trail
	// records the identity as holding; see Broker.verifyGroupAuthorization.
	AllowedGroups []string `mapstructure:"allowed_groups"`
	AllowedRoles  []string `mapstructure:"allowed_roles"`
}

// ResearchPolicies contains research computing specific policies
type ResearchPolicies struct {
	EnableProjectGroups           bool `mapstructure:"enable_project_groups"`
	EnableInstitutionalValidation bool `mapstructure:"enable_institutional_validation"`
	EnableAllocationChecking      bool `mapstructure:"enable_allocation_checking"`
	EnableDataUseAgreements       bool `mapstructure:"enable_data_use_agreements"`
}

// LocationHistoryConfig controls how per-user login location history is stored
// for the "unusual location" risk-score signal.
type LocationHistoryConfig struct {
	// HistoryWindow is how far back recorded locations are considered "known".
	// Entries older than this are ignored during checks and pruned on write.
	// Defaults to 90 days when zero.
	HistoryWindow time.Duration `mapstructure:"history_window"`

	// MaxLocationsPerUser caps the number of location entries kept per user.
	// When the cap is hit the oldest entry is evicted.  Defaults to 10.
	MaxLocationsPerUser int `mapstructure:"max_locations_per_user"`

	// PersistPath is an optional file path where the location history is
	// saved as JSON so it survives broker restarts.  Leave empty to use
	// an in-memory-only store.
	PersistPath string `mapstructure:"persist_path"`
}

// AuthenticationConfig contains authentication policies
type AuthenticationConfig struct {
	TokenLifetime         time.Duration                   `mapstructure:"token_lifetime"`
	RefreshThreshold      time.Duration                   `mapstructure:"refresh_threshold"`
	MaxConcurrentSessions int                             `mapstructure:"max_concurrent_sessions"`
	IdleTimeout           time.Duration                   `mapstructure:"idle_timeout"`
	RequireGroups         []string                        `mapstructure:"require_groups"`
	Policies              map[string]AuthenticationPolicy `mapstructure:"policies"`
	NetworkRequirements   NetworkRequirements             `mapstructure:"network_requirements"`
	TimeBasedPolicies     TimeBasedPolicies               `mapstructure:"time_based_policies"`
	RiskPolicies          []RiskPolicy                    `mapstructure:"risk_policies"`
	GeoIPDatabasePath     string                          `mapstructure:"geoip_database_path"`
	LocationHistory       LocationHistoryConfig           `mapstructure:"location_history"`

	// MaxPendingAuthsPerSource caps the authentications one account may have in
	// progress from one source address at the same time — logins that have started a
	// device flow and have not been approved yet.
	//
	// (#163) Pending logins used to be counted against MaxConcurrentSessions, which
	// is keyed on the account alone. The account is the one field of an authenticate
	// request that an unauthenticated remote client chooses, so that cap could be
	// filled on somebody else's behalf and their next login refused. This one is
	// keyed on the account *and* the address the login came from, which the client
	// does not choose. Zero means the broker's default; see
	// Broker.maxPendingAuthsPerSource for the bounds applied to it.
	MaxPendingAuthsPerSource int `mapstructure:"max_pending_auths_per_source"`

	// PendingAuthLifetime is how long an authentication that is never completed may
	// hold one of those slots, measured on the broker's clock rather than on the
	// device code's. Zero means the default. A provider may issue a device code good
	// for 24 hours, and an abandoned login held its slot — and until #163 a slice of
	// its account's session cap — for that entire time.
	PendingAuthLifetime time.Duration `mapstructure:"pending_auth_lifetime"`

	// RequireLocalAccount refuses a login for an account the broker cannot resolve
	// locally, before the request reaches the identity provider at all. Defaults to
	// true (set in setDefaults). See Broker.denyIfNoLocalAccount.
	RequireLocalAccount bool `mapstructure:"require_local_account"`

	// AllowPrivilegedAccounts names the privileged local accounts an OIDC identity
	// may log in as. By default no identity may bind to uid 0 or to any account with
	// uid < PrivilegedUIDThreshold, whatever the token says, because that binding is
	// the highest-value target on the host and every other check in front of it is
	// operator-configurable. Listing an account here is a deliberate exception.
	// See Broker.verifyLocalAccountIsBindable (#159).
	AllowPrivilegedAccounts []string `mapstructure:"allow_privileged_accounts"`
}

// AuthenticationPolicy defines access control policies
type AuthenticationPolicy struct {
	RequireGroups                   []string      `mapstructure:"require_groups"`
	RequireDeviceTrust              bool          `mapstructure:"require_device_trust"`
	MaxSessionDuration              time.Duration `mapstructure:"max_session_duration"`
	RequireReauthForNewHosts        bool          `mapstructure:"require_reauth_for_new_hosts"`
	RequireInstitutionalAffiliation bool          `mapstructure:"require_institutional_affiliation"`
	RequireAllocationVerification   bool          `mapstructure:"require_allocation_verification"`
	RequireProjectMembership        string        `mapstructure:"require_project_membership"`
	AuditLevel                      string        `mapstructure:"audit_level"`
	AllowUnstrustedDevices          bool          `mapstructure:"allow_untrusted_devices"`
	RequireAdditionalMFA            bool          `mapstructure:"require_additional_mfa"`
	NoDataExport                    bool          `mapstructure:"no_data_export"`
	SessionRecording                bool          `mapstructure:"session_recording"`
	RequireApprovalFor              []string      `mapstructure:"require_approval_for"`
	IPWhitelist                     []string      `mapstructure:"ip_whitelist"`
}

// NetworkRequirements defines network-level requirements
type NetworkRequirements struct {
	RequireTailscale      bool   `mapstructure:"require_tailscale"`
	TailscaleAPIKey       string `mapstructure:"tailscale_api_key"`
	ValidateDeviceTrust   bool   `mapstructure:"validate_device_trust"`
	RequirePrivateNetwork bool   `mapstructure:"require_private_network"`

	// UnknownSourceIP decides what the requirements above do with a login the
	// broker cannot place on any network: one that arrived with no source_ip.
	// That is neither rare nor an attack — a login at the physical console has no
	// peer address, and neither does one whose PAM_RHOST is a resolved hostname
	// rather than an address, since source_ip carries an address or nothing.
	//
	// (#169) It is required, and has no default, whenever a requirement above is
	// enabled: the implicit answer was the defect. An absent source_ip went
	// through isPrivateIP(""), came back false, and denied every login on the
	// host. "Unknown" and "on a public network" are different facts, and the
	// operator is the only one who can say which way an unknown falls.
	UnknownSourceIP string `mapstructure:"unknown_source_ip"`
}

// The values UnknownSourceIP takes. Deny is the fail-closed answer and the one
// to prefer; Allow is for a host whose console logins matter more than the
// requirement, and every login it lets through is audited as a waiver.
const (
	UnknownSourceIPDeny  = "deny"
	UnknownSourceIPAllow = "allow"
)

// TimeBasedPolicies defines time-based access controls
type TimeBasedPolicies struct {
	AcademicCalendar AcademicCalendar  `mapstructure:"academic_calendar"`
	ResearchSchedule ResearchSchedule  `mapstructure:"research_schedule"`
	TimeRestrictions []TimeRestriction `mapstructure:"time_restrictions"`
	GeoRestrictions  []GeoRestriction  `mapstructure:"geo_restrictions"`
}

// AcademicCalendar defines academic calendar periods
type AcademicCalendar struct {
	FallSemester   string `mapstructure:"fall_semester"`
	SpringSemester string `mapstructure:"spring_semester"`
	SummerSession  string `mapstructure:"summer_session"`
}

// ResearchSchedule defines research computing schedule
type ResearchSchedule struct {
	MaintenanceWindows  []string `mapstructure:"maintenance_windows"`
	HolidayRestrictions []string `mapstructure:"holiday_restrictions"`
}

// TimeRestriction defines time-based access restrictions
type TimeRestriction struct {
	Providers    []string `mapstructure:"providers"`
	AllowedHours string   `mapstructure:"allowed_hours"`
	Timezone     string   `mapstructure:"timezone"`
	Exceptions   []string `mapstructure:"exceptions"`
}

// GeoRestriction defines geographic access restrictions
type GeoRestriction struct {
	Providers        []string `mapstructure:"providers"`
	AllowedCountries []string `mapstructure:"allowed_countries"`
	BlockedCountries []string `mapstructure:"blocked_countries"`
}

// RiskPolicy defines risk-based access policies
type RiskPolicy struct {
	Condition      string `mapstructure:"condition"`
	Action         string `mapstructure:"action"`
	Recommendation string `mapstructure:"recommendation"`
}

// SecurityConfig contains security-related configuration
type SecurityConfig struct {
	TokenEncryptionKey string          `mapstructure:"token_encryption_key"`
	AuditEnabled       bool            `mapstructure:"audit_enabled"`
	SecureTokenStorage bool            `mapstructure:"secure_token_storage"`
	TLSVerification    TLSVerification `mapstructure:"tls_verification"`
	RateLimiting       RateLimiting    `mapstructure:"rate_limiting"`
	RequirePKCE        bool            `mapstructure:"require_pkce"`
	VerifyAudience     bool            `mapstructure:"verify_audience"`
	RequireAuthTime    bool            `mapstructure:"require_auth_time"`
	MaxTokenAge        time.Duration   `mapstructure:"max_token_age"`
	ClockSkewTolerance time.Duration   `mapstructure:"clock_skew_tolerance"`
}

// TLSVerification contains TLS verification settings
type TLSVerification struct {
	// PinnedCertificates is a list of SHA-256 fingerprints (lowercase hex,
	// with or without colon separators) of certificates that must appear in
	// the server's TLS chain. When non-empty, connections whose chain does
	// not contain a matching certificate are rejected.
	PinnedCertificates []string `mapstructure:"pinned_certificates"`
	// TrustedCABundle is the path to a PEM file containing one or more CA
	// certificates that replace the system trust store for OIDC provider
	// connections. Leave empty to use the system store.
	TrustedCABundle string `mapstructure:"trusted_ca_bundle"`
	// SkipTLSVerify disables TLS certificate verification. This is insecure
	// and is only permitted when the OIDC_AUTH_DEV environment variable is
	// set. A loud warning is logged whenever this setting is active.
	SkipTLSVerify bool `mapstructure:"skip_tls_verify"`
}

// RateLimiting contains rate limiting settings
type RateLimiting struct {
	// MaxRequestsPerMinute is the budget for starting an authentication, per
	// requested account — not a host-wide total. (#160) It was applied per peer
	// uid, which is always 0 on a socket that only root may use, so a single
	// bucket governed the whole machine and any caller could spend every login's
	// budget. Requests about an existing session (check_session and friends) draw
	// on a separate, larger budget so that a login already in flight can finish.
	MaxRequestsPerMinute int `mapstructure:"max_requests_per_minute"`

	// MaxConcurrentAuths caps authentications in progress at once, host-wide.
	MaxConcurrentAuths int `mapstructure:"max_concurrent_auths"`
}

// (#170) The cloud: section — provider, auto_discovery, AWS Parameter Store,
// Azure Key Vault, GCP Secret Manager — was deleted rather than implemented.
// Nothing in the repository ever read a field of it, there is no cloud SDK in
// go.mod, and it appeared in the shipped configs as though secrets could be
// fetched from a parameter store. Use the "env:" and "file:" secret prefixes
// (resolveSecretValue) with whatever your platform already injects.

// AuditConfig contains audit logging configuration
type AuditConfig struct {
	Enabled                  bool          `mapstructure:"enabled"`
	Format                   string        `mapstructure:"format"`
	Outputs                  []AuditOutput `mapstructure:"outputs"`
	Events                   []string      `mapstructure:"events"`
	IncludeTailscaleMetadata bool          `mapstructure:"include_tailscale_metadata"`
	IncludeDeviceFingerprint bool          `mapstructure:"include_device_fingerprint"`
	IncludeNetworkPath       bool          `mapstructure:"include_network_path"`
	ComplianceFrameworks     []string      `mapstructure:"compliance_frameworks"`
	RetentionPeriod          string        `mapstructure:"retention_period"`
	// BufferSize is the capacity of the in-memory audit event channel.
	// Defaults to 1000 when ≤ 0.
	BufferSize int `mapstructure:"buffer_size"`
	// OverflowStrategy controls what happens when the event buffer is full.
	// Valid values:
	//   "block" – block the caller until buffer space is available (backpressure) (default)
	//   "sync"  – bypass the channel and write the event synchronously
	//   "drop"  – discard the event and increment the dropped counter (must be
	//             explicitly opted into; audit records can be lost under load)
	OverflowStrategy string `mapstructure:"overflow_strategy"`
}

// AuditOutput defines where audit logs are sent
type AuditOutput struct {
	Type     string            `mapstructure:"type"`
	Path     string            `mapstructure:"path"`
	URL      string            `mapstructure:"url"`
	Headers  map[string]string `mapstructure:"headers"`
	Facility string            `mapstructure:"facility"`
	Severity string            `mapstructure:"severity"`
	Rotation string            `mapstructure:"rotation"`
}

// LoadConfig loads configuration from file
func LoadConfig(configPath string) (*Config, error) {
	v := viper.New()

	// Set defaults
	setDefaults(v)

	// Set config file path
	v.SetConfigFile(configPath)
	v.SetConfigType("yaml")

	// Enable environment variable support for safe settings only
	v.SetEnvPrefix("OIDC_AUTH")
	bindSafeEnvironmentVariables(v)

	if err := checkConfigFilePermissions(configPath); err != nil {
		return nil, err
	}

	// Try to read config file
	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			// Config file not found, use defaults and environment variables
			return loadFromEnvironment(v)
		}
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var config Config
	if err := unmarshalStrict(v, &config); err != nil {
		return nil, err
	}

	if err := resolveSecretReferences(&config); err != nil {
		return nil, fmt.Errorf("failed to resolve secret references: %w", err)
	}

	if err := validateSecurityConfig(&config); err != nil {
		return nil, err
	}

	return &config, nil
}

// configFilePermissionMask is the set of permission bits that must be clear on
// the broker configuration: every group and other bit, plus owner-execute.
//
// (#209) The mask used to be 0137, which permits group-read — on a host whose
// config is chown'd to a service group, that is the whole file readable by that
// group. 0177 leaves exactly 0600 (and 0400) acceptable.
const configFilePermissionMask = 0177

// checkConfigFilePermissions refuses a configuration file that anyone but root
// can read.
//
// This file holds the AES-256 token encryption key and every client secret, and
// the multi-user host is the host this product exists for. Both installers used
// to write it 0644, and this check only logged a WARNING to stderr and let the
// broker serve — validating the key for strength and then publishing it to every
// local user. A file mode is not something the operator can be warned about
// once at startup and expected to notice, so it is fatal.
//
// A missing file is not an error here: LoadConfig falls back to defaults and the
// environment, and ReadInConfig reports it.
func checkConfigFilePermissions(configPath string) error {
	info, err := os.Stat(configPath)
	if err != nil {
		return nil
	}

	mode := info.Mode().Perm()
	if mode&configFilePermissionMask == 0 {
		return nil
	}

	if isDevelopmentMode() {
		log.Printf("WARNING: config file %s has permissions %04o, which let processes other than root read the token encryption key and every client secret (development mode)", configPath, mode)
		return nil
	}

	return fmt.Errorf("config file %s has permissions %04o: it holds the token encryption key and every client secret, so it must not be readable by anyone but root (chown root:root %s && chmod 600 %s); set OIDC_AUTH_DEV=true to override for development",
		configPath, mode, configPath, configPath)
}

// AllowUnknownKeysEnv names the environment variable that turns the unknown-key
// error below into a warning.
const AllowUnknownKeysEnv = "OIDC_AUTH_ALLOW_UNKNOWN_CONFIG_KEYS"

// unmarshalStrict decodes the configuration and refuses any key no field reads.
//
// (#170) The loader used viper.Unmarshal, so every unrecognised key at every
// depth was discarded without a word. That is not a tidiness problem: the keys
// operators had actually written included `pin_certificates` (the field is
// `pinned_certificates`), so certificate pinning was off in every configuration
// that switched it on, and whole `policy:` and `ssh:` blocks that read as the
// access-control rules of the system were inert. A key that turns a security
// check off has to be louder than the check being off, and startup is the only
// moment anybody is looking.
//
// The escape hatch exists because refusing to start is not free: the shipped PAM
// stack has no password fallback (#160), so a broker that will not load is a
// host nobody can log into. An operator who meets this on upgrade can set
// OIDC_AUTH_ALLOW_UNKNOWN_CONFIG_KEYS=true in the unit, get the same list of
// keys as a warning, and clean the file up without being locked out first. It
// cannot weaken a setting the broker does read.
func unmarshalStrict(v *viper.Viper, config *Config) error {
	err := v.UnmarshalExact(config)
	if err == nil {
		return nil
	}

	if strings.ToLower(os.Getenv(AllowUnknownKeysEnv)) == "true" {
		log.Printf("WARNING: configuration contains keys the broker does not read; they have NO effect: %v "+
			"(continuing because %s=true)", err, AllowUnknownKeysEnv)
		// UnmarshalExact aborts part-way through, so decode again permissively.
		if err := v.Unmarshal(config); err != nil {
			return fmt.Errorf("failed to unmarshal config: %w", err)
		}
		return nil
	}

	return fmt.Errorf("failed to unmarshal config: %w (a key the broker does not read is a setting that does "+
		"nothing — remove it, or set %s=true to start anyway)", err, AllowUnknownKeysEnv)
}

// loadFromEnvironment loads configuration from environment variables
func loadFromEnvironment(v *viper.Viper) (*Config, error) {
	var config Config

	// Load from environment variables
	if err := v.Unmarshal(&config); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config from environment: %w", err)
	}

	if err := resolveSecretReferences(&config); err != nil {
		return nil, fmt.Errorf("failed to resolve secret references: %w", err)
	}

	// Check for required environment variables
	if providerURL := os.Getenv("OIDC_PROVIDER_URL"); providerURL != "" {
		clientID := os.Getenv("OIDC_CLIENT_ID")
		if clientID == "" {
			return nil, fmt.Errorf("OIDC_CLIENT_ID environment variable required when OIDC_PROVIDER_URL is set")
		}

		// Create minimal provider configuration
		config.OIDC.Providers = []OIDCProvider{
			{
				Name:     "default",
				Issuer:   providerURL,
				ClientID: clientID,
				Scopes:   []string{"openid", "email", "profile"},
				UserMapping: UserMapping{
					// (#159) No StripEmailDomain here, deliberately. Enabling it requires
					// pinning allowed_email_domains, and an environment-derived config has
					// no way to know the operator's domain. So an "email" claim must equal
					// the local account name; if it does not, verifyIdentityBinding refuses
					// the login and names the two keys to set. That is the fail-closed
					// direction: the alternative is guessing a domain pin.
					UsernameClaim: "email",
					EmailClaim:    "email",
					NameClaim:     "name",
					GroupsClaim:   "groups",
				},
				EnabledForLogin: true,
			},
		}
	}

	if err := validateSecurityConfig(&config); err != nil {
		return nil, err
	}

	return &config, nil
}

// setDefaults sets default configuration values
func setDefaults(v *viper.Viper) {
	// Server defaults
	v.SetDefault("server.socket_path", "/var/run/oidc-auth/broker.sock")
	v.SetDefault("server.log_level", "info")
	v.SetDefault("server.audit_log", "/var/log/oidc-auth/audit.log")
	v.SetDefault("server.socket_mode", 0660)
	v.SetDefault("server.socket_group", "")
	v.SetDefault("server.require_peer_auth", true)
	v.SetDefault("server.read_timeout", "30s")
	v.SetDefault("server.write_timeout", "30s")

	// Authentication defaults
	v.SetDefault("authentication.token_lifetime", "8h")
	v.SetDefault("authentication.refresh_threshold", "1h")
	v.SetDefault("authentication.max_concurrent_sessions", 10)
	// (#163) An unfinished login is bounded per (account, source address) and by its
	// own clock, and a login for an account this host does not have is refused before
	// it reaches the provider.
	v.SetDefault("authentication.max_pending_auths_per_source", 5)
	v.SetDefault("authentication.pending_auth_lifetime", "15m")
	v.SetDefault("authentication.require_local_account", true)

	// Security defaults
	v.SetDefault("security.audit_enabled", true)
	v.SetDefault("security.secure_token_storage", true)
	v.SetDefault("security.require_pkce", true)
	v.SetDefault("security.verify_audience", true)
	v.SetDefault("security.require_auth_time", false)
	v.SetDefault("security.max_token_age", "24h")
	v.SetDefault("security.clock_skew_tolerance", "5m")

	// Audit defaults
	v.SetDefault("audit.enabled", true)
	v.SetDefault("audit.format", "json")
	v.SetDefault("audit.events", []string{
		"authentication_attempts",
		"authorization_decisions",
		"token_validation",
		"configuration_changes",
	})
	v.SetDefault("audit.retention_period", "7_years")
}

// Validate validates the configuration
func (c *Config) Validate() error {
	// Validate server configuration
	if c.Server.SocketPath == "" {
		return fmt.Errorf("server.socket_path is required")
	}

	// Validate OIDC providers
	if len(c.OIDC.Providers) == 0 {
		return fmt.Errorf("at least one OIDC provider must be configured")
	}

	for i, provider := range c.OIDC.Providers {
		if provider.Name == "" {
			return fmt.Errorf("provider[%d].name is required", i)
		}
		if provider.Issuer == "" {
			return fmt.Errorf("provider[%d].issuer is required", i)
		}
		// Endpoints must be HTTPS so tokens and codes are never sent in clear.
		// http:// (and localhost) is permitted only in development mode.
		for label, endpoint := range map[string]string{
			"issuer":            provider.Issuer,
			"device_endpoint":   provider.DeviceEndpoint,
			"token_endpoint":    provider.TokenEndpoint,
			"userinfo_endpoint": provider.UserInfoEndpoint,
			"jwks_uri":          provider.JWKSUri,
		} {
			if err := validateHTTPSEndpoint(endpoint); err != nil {
				return fmt.Errorf("provider[%d].%s: %w", i, label, err)
			}
		}
		if provider.ClientID == "" {
			return fmt.Errorf("provider[%d].client_id is required", i)
		}
		if len(provider.Scopes) == 0 {
			return fmt.Errorf("provider[%d].scopes is required", i)
		}

		// Validate required scopes
		hasOpenID := false
		for _, scope := range provider.Scopes {
			if scope == "openid" {
				hasOpenID = true
				break
			}
		}
		if !hasOpenID {
			return fmt.Errorf("provider[%d].scopes must include 'openid'", i)
		}

		// (#159) Stripping the domain off an email-shaped claim lets the identity
		// provider decide which local account a login binds to, so the domains it may
		// come from have to be pinned. Refused here rather than at first login: an
		// operator who mis-set this should find out when the broker starts, not when
		// somebody discovers what it admits.
		m := provider.UserMapping
		if m.StripEmailDomain && len(m.AllowedEmailDomains) == 0 {
			return fmt.Errorf("provider[%d] (%s) sets username_claim_strip_domain but no allowed_email_domains; "+
				"pin the domains whose local part may become a local username", i, provider.Name)
		}
		for _, d := range m.AllowedEmailDomains {
			if strings.TrimSpace(d) == "" {
				return fmt.Errorf("provider[%d] (%s) has an empty entry in allowed_email_domains", i, provider.Name)
			}
			if strings.ContainsAny(d, "*?") {
				return fmt.Errorf("provider[%d] (%s) allowed_email_domains entry %q contains a wildcard; "+
					"domains are matched exactly, since a wildcard re-opens the subdomain an attacker can "+
					"get a verified address under", i, provider.Name, d)
			}
			if strings.Contains(d, "@") {
				return fmt.Errorf("provider[%d] (%s) allowed_email_domains entry %q looks like an address; "+
					"list the domain part only", i, provider.Name, d)
			}
		}
	}

	for _, account := range c.Authentication.AllowPrivilegedAccounts {
		if strings.TrimSpace(account) == "" {
			return fmt.Errorf("authentication.allow_privileged_accounts has an empty entry")
		}
	}

	// Validate authentication configuration
	if c.Authentication.TokenLifetime <= 0 {
		return fmt.Errorf("authentication.token_lifetime must be positive")
	}
	if c.Authentication.RefreshThreshold <= 0 {
		return fmt.Errorf("authentication.refresh_threshold must be positive")
	}
	if c.Authentication.MaxConcurrentSessions <= 0 {
		return fmt.Errorf("authentication.max_concurrent_sessions must be positive")
	}
	if c.Authentication.RefreshThreshold >= c.Authentication.TokenLifetime {
		return fmt.Errorf("authentication.refresh_threshold (%v) must be less than token_lifetime (%v)",
			c.Authentication.RefreshThreshold, c.Authentication.TokenLifetime)
	}

	if err := validateNetworkRequirements(c.Authentication.NetworkRequirements); err != nil {
		return err
	}

	return nil
}

// validateNetworkRequirements refuses a network requirement whose behaviour on a
// login with no source_ip has been left implicit.
//
// (#169) A requirement is evaluated against source_ip, and some logins have none
// — the console, and any PAM_RHOST that is a hostname rather than an address.
// Until the operator says so, the broker cannot tell whether such a login is
// meant to pass or to be refused, and the answer it used to reach on its own
// (isPrivateIP("") is false, therefore deny) refused every login on the host.
// Refused at startup rather than at first login, for the same reason as the
// email-domain check above: an operator who mis-set this should find out when the
// broker starts.
func validateNetworkRequirements(nr NetworkRequirements) error {
	switch nr.UnknownSourceIP {
	case UnknownSourceIPDeny, UnknownSourceIPAllow:
		return nil
	case "":
		if !nr.RequirePrivateNetwork && !nr.RequireTailscale {
			return nil // nothing consults it
		}
		return fmt.Errorf("authentication.network_requirements.unknown_source_ip must be %q or %q "+
			"when require_private_network or require_tailscale is enabled: a login with no source_ip "+
			"(one at the console, or one whose PAM_RHOST is a hostname rather than an address) cannot "+
			"satisfy a network requirement, and leaving that implicit denied every login",
			UnknownSourceIPDeny, UnknownSourceIPAllow)
	default:
		return fmt.Errorf("authentication.network_requirements.unknown_source_ip is %q; must be %q or %q",
			nr.UnknownSourceIP, UnknownSourceIPDeny, UnknownSourceIPAllow)
	}
}

// validateHTTPSEndpoint ensures a configured OIDC endpoint URL uses HTTPS.
// Empty values are allowed (the field is optional). In development mode
// (OIDC_AUTH_DEV) http:// and localhost are tolerated to ease local testing.
func validateHTTPSEndpoint(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if u.Scheme == "https" {
		return nil
	}
	if isDevelopmentMode() {
		return nil
	}
	return fmt.Errorf("must use https (got %q); set OIDC_AUTH_DEV=true to override for development", u.Scheme)
}

// isDevelopmentMode checks if development mode is enabled via OIDC_AUTH_DEV environment variable.
func isDevelopmentMode() bool {
	val := strings.ToLower(os.Getenv("OIDC_AUTH_DEV"))
	return val == "true" || val == "1" || val == "yes"
}

// IsDevelopmentMode reports whether development mode is enabled (OIDC_AUTH_DEV).
// Security-relaxing options (e.g. skipping audience verification) must only take
// effect when this returns true.
func IsDevelopmentMode() bool {
	return isDevelopmentMode()
}

// bindSafeEnvironmentVariables binds only non-security-critical config keys to environment variables.
// Security booleans (secure_token_storage, verify_audience, require_pkce, skip_tls_verify) are NOT
// bound in production mode — they can only come from the config file or defaults.
func bindSafeEnvironmentVariables(v *viper.Viper) {
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))

	// Server settings (safe)
	safeKeys := []string{
		"server.socket_path",
		"server.log_level",
		"server.audit_log",
		"server.socket_group",
		"server.read_timeout",
		"server.write_timeout",

		// Authentication settings (safe)
		"authentication.token_lifetime",
		"authentication.refresh_threshold",
		"authentication.max_concurrent_sessions",

		// Audit settings (safe)
		"audit.format",
		"audit.retention_period",

		// Security settings (safe subset)
		"security.token_encryption_key",
		"security.rate_limiting.max_requests_per_minute",
		"security.rate_limiting.max_concurrent_auths",
	}

	for _, key := range safeKeys {
		_ = v.BindEnv(key)
	}

	// In development mode, also bind security-critical settings with a warning
	if isDevelopmentMode() {
		log.Printf("WARNING: Development mode enabled (OIDC_AUTH_DEV=true). Security settings can be overridden via environment variables. DO NOT use in production.")

		securityKeys := []string{
			"security.secure_token_storage",
			"security.verify_audience",
			"security.require_pkce",
			"security.tls_verification.skip_tls_verify",
		}

		for _, key := range securityKeys {
			_ = v.BindEnv(key)
		}
	}
}

// validateSecurityConfig validates that security-critical settings are not weakened.
// In development mode, weakened settings produce warnings instead of errors.
func validateSecurityConfig(cfg *Config) error {
	devMode := isDevelopmentMode()

	if !cfg.Security.SecureTokenStorage {
		if devMode {
			log.Printf("WARNING: secure_token_storage is disabled (development mode)")
		} else {
			return fmt.Errorf("security.secure_token_storage must be enabled; set OIDC_AUTH_DEV=true to override for development")
		}
	}

	if !cfg.Security.VerifyAudience {
		if devMode {
			log.Printf("WARNING: verify_audience is disabled (development mode)")
		} else {
			return fmt.Errorf("security.verify_audience must be enabled; set OIDC_AUTH_DEV=true to override for development")
		}
	}

	if !cfg.Security.RequirePKCE {
		if devMode {
			log.Printf("WARNING: require_pkce is disabled (development mode)")
		} else {
			return fmt.Errorf("security.require_pkce must be enabled; set OIDC_AUTH_DEV=true to override for development")
		}
	}

	if cfg.Security.TLSVerification.SkipTLSVerify {
		if devMode {
			log.Printf("WARNING: skip_tls_verify is enabled (development mode)")
		} else {
			return fmt.Errorf("security.tls_verification.skip_tls_verify must be disabled; set OIDC_AUTH_DEV=true to override for development")
		}
	}

	return nil
}

// resolveSecretReferences resolves secret values that use reference prefixes:
//   - "env:VAR_NAME" reads the value from the named environment variable
//   - "file:/path/to/secret" reads the value from a file (whitespace-trimmed)
//   - Plain values are passed through unchanged
func resolveSecretReferences(cfg *Config) error {
	// Resolve provider client secrets
	for i := range cfg.OIDC.Providers {
		resolved, err := resolveSecretValue(cfg.OIDC.Providers[i].ClientSecret)
		if err != nil {
			return fmt.Errorf("provider %q client_secret: %w", cfg.OIDC.Providers[i].Name, err)
		}
		cfg.OIDC.Providers[i].ClientSecret = resolved
	}

	// Resolve token encryption key
	resolved, err := resolveSecretValue(cfg.Security.TokenEncryptionKey)
	if err != nil {
		return fmt.Errorf("security.token_encryption_key: %w", err)
	}
	cfg.Security.TokenEncryptionKey = resolved

	return nil
}

// resolveSecretValue resolves a single secret value. It returns the value
// unchanged if it does not carry a recognized prefix.
func resolveSecretValue(value string) (string, error) {
	if value == "" {
		return value, nil
	}

	if strings.HasPrefix(value, "env:") {
		envVar := strings.TrimPrefix(value, "env:")
		envVal := os.Getenv(envVar)
		if envVal == "" {
			return "", fmt.Errorf("environment variable %q is not set or empty", envVar)
		}
		return envVal, nil
	}

	if strings.HasPrefix(value, "file:") {
		filePath := strings.TrimPrefix(value, "file:")
		// gosec G304, accepted: reading a caller-named path is the whole feature.
		// The name comes from the broker's own configuration file, which is
		// root-owned and is already trusted with the secret itself — a config that
		// can write "file:/etc/oidc-auth/client-secret" can equally write the secret
		// inline, so this indirection grants no reach that the config did not have.
		data, err := os.ReadFile(filePath) // #nosec G304 -- path comes from the trusted root-owned config
		if err != nil {
			return "", fmt.Errorf("failed to read secret file %q: %w", filePath, err)
		}
		return strings.TrimSpace(string(data)), nil
	}

	return value, nil
}
