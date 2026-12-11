package server

import (
	"errors"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	PublicHost       string `yaml:"public_host"`
	DispatchAddr     string `yaml:"dispatch_addr"`
	NotificationAddr string `yaml:"notification_addr"`
	SwitchboardAddr  string `yaml:"switchboard_addr"`
	HTTPAuthAddr     string `yaml:"http_auth_addr"`
	HTTPAuthTLSCert  string `yaml:"http_auth_tls_cert"`
	HTTPAuthTLSKey   string `yaml:"http_auth_tls_key"`
	DatabasePath     string `yaml:"database_path"`
}

func DefaultConfig() Config {
	return Config{
		PublicHost:       "127.0.0.1",
		DispatchAddr:     "127.0.0.1:1863",
		NotificationAddr: "127.0.0.1:1864",
		SwitchboardAddr:  "127.0.0.1:1865",
		HTTPAuthAddr:     "127.0.0.1:1866",
		DatabasePath:     "msnpd.db",
	}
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
