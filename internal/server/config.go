package server

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	PublicHost             string `yaml:"public_host"`
	DispatchAddr           string `yaml:"dispatch_addr"`
	NotificationAddr       string `yaml:"notification_addr"`
	SwitchboardAddr        string `yaml:"switchboard_addr"`
	DispatchPublicAddr     string `yaml:"dispatch_public_addr,omitempty"`
	NotificationPublicAddr string `yaml:"notification_public_addr,omitempty"`
	SwitchboardPublicAddr  string `yaml:"switchboard_public_addr,omitempty"`
	HTTPAuthAddr           string `yaml:"http_auth_addr"`
	HTTPAuthPublicURL      string `yaml:"http_auth_public_url,omitempty"`
	HTTPAuthTLSCert        string `yaml:"http_auth_tls_cert"`
	HTTPAuthTLSKey         string `yaml:"http_auth_tls_key"`
	MSNP24TLSAddr          string `yaml:"msnp24_tls_addr,omitempty"`
	MSNP24TLSCert          string `yaml:"msnp24_tls_cert,omitempty"`
	MSNP24TLSKey           string `yaml:"msnp24_tls_key,omitempty"`
	HTTPAuthCRLFile        string `yaml:"http_auth_crl_file,omitempty"`
	PPCRLConfigFile        string `yaml:"ppcrlconfig_file,omitempty"`
	DatabasePath           string `yaml:"database_path"`
	SignupEnabled          bool   `yaml:"signup_enabled"`
	MPOPEndpointLimit      int    `yaml:"mpop_endpoint_limit"`
	// MPOPOverflowTransfer reconstructs the undocumented MSNP16+ endpoint
	// transfer behavior: instead of rejecting a sign-in beyond the endpoint
	// limit, the oldest endpoint receives a server-initiated XFR NS transfer
	// with the M (MPOP) flag. Single-node servers transfer back to the same
	// notification server address; the hop-count cookie is what keeps a
	// client from looping forever.
	MPOPOverflowTransfer bool   `yaml:"mpop_overflow_transfer"`
	IRCAddr              string `yaml:"irc_addr,omitempty"`
	YMSGAddr             string `yaml:"ymsg_addr,omitempty"`
}

func DefaultConfig() Config {
	return Config{
		PublicHost:        "127.0.0.1",
		DispatchAddr:      "127.0.0.1:1863",
		NotificationAddr:  "127.0.0.1:1864",
		SwitchboardAddr:   "127.0.0.1:1865",
		HTTPAuthAddr:      "127.0.0.1:1866",
		DatabasePath:      "msnpd.db",
		SignupEnabled:     false,
		MPOPEndpointLimit: 10,
	}
}

func validHTTPAuthPublicURL(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	return validMsgrConfigHost(u.Host)
}

func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.PublicHost == "" || cfg.DispatchAddr == "" || cfg.NotificationAddr == "" || cfg.SwitchboardAddr == "" || cfg.HTTPAuthAddr == "" || cfg.DatabasePath == "" {
		return cfg, errors.New("config values must not be empty")
	}
	if (cfg.HTTPAuthTLSCert == "") != (cfg.HTTPAuthTLSKey == "") {
		return cfg, errors.New("http_auth_tls_cert and http_auth_tls_key must be configured together")
	}
	if (cfg.MSNP24TLSCert == "") != (cfg.MSNP24TLSKey == "") {
		return cfg, errors.New("msnp24_tls_cert and msnp24_tls_key must be configured together")
	}
	if (cfg.MSNP24TLSAddr == "") != (cfg.MSNP24TLSCert == "") {
		return cfg, errors.New("msnp24_tls_addr, msnp24_tls_cert, and msnp24_tls_key must be configured together")
	}
	if cfg.MPOPEndpointLimit < 0 {
		return cfg, errors.New("mpop_endpoint_limit must not be negative")
	}
	for name, value := range map[string]string{
		"dispatch_public_addr":     cfg.DispatchPublicAddr,
		"notification_public_addr": cfg.NotificationPublicAddr,
		"switchboard_public_addr":  cfg.SwitchboardPublicAddr,
	} {
		if value == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(value); err != nil {
			return cfg, errors.New(name + " must be a host:port address")
		}
	}
	if cfg.HTTPAuthPublicURL != "" && !validHTTPAuthPublicURL(cfg.HTTPAuthPublicURL) {
		return cfg, errors.New("http_auth_public_url must be an absolute http or https URL without a path, query, fragment, or userinfo")
	}
	return cfg, nil
}

func WriteDefaultConfig(path string) error {
	cfg := DefaultConfig()
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
