package config

type WAAPConfig struct {
	TrustedSyslogProducers  string `mapstructure:"trusted_syslog_producers"`
	Enabled                 bool   `mapstructure:"enabled"`
	LogBridgeEnabled        bool   `mapstructure:"log_bridge_enabled"`
	TrustedLogProducers     string `mapstructure:"trusted_log_producers"`
	EnforcementMode         string `mapstructure:"enforcement_mode" validate:"required,oneof=enforcing audit"`
	BruteforceLogs          string `mapstructure:"bruteforce_logs" validate:"log_path_or_auto"`
	BruteforceThreshold     int    `mapstructure:"bruteforce_threshold" validate:"min=1"`
	BruteforceWindowSeconds int    `mapstructure:"bruteforce_window_seconds" validate:"min=1"`
	ModsecLogs              string `mapstructure:"modsec_logs" validate:"log_path_optional"`
}
