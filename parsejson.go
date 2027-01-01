package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const (
	configFileName    = "config.json"
	defaultSocksAddr  = "127.0.0.1:1080"
	defaultServerAddr = "127.0.0.1:61666"
	defaultServerName = "example.com"
	defaultLabelBytes = 12
	defaultPSKBytes   = 32
	handshakePrefix   = 3 // uint24 record length in handshake. u can change this parameter
	tls13Prefix       = 2 // extra 2 bytes for writing in certificate in TLS13 at rating length of chain
)

type Config struct {
	Server        string       `json:"server"`
	SocksServer   string       `json:"localhost"`
	ServerName    string       `json:"servername"`
	Label         string       `json:"label"`
	PreSharedKey  string       `json:"sharedkey"`
	Fingerprint   string       `json:"fingerprint"`
	PaddingParams *FurjeConfig `json:"furje,omitempty"`
}

type FurjeConfig struct {
	W1       float64 `json:"w1,omitempty"`
	W2       float64 `json:"w2,omitempty"`
	Freq1Min float64 `json:"freq1_min,omitempty"`
	Freq1Max float64 `json:"freq1_max,omitempty"`
	Freq2Min float64 `json:"freq2_min,omitempty"`
	Freq2Max float64 `json:"freq2_max,omitempty"`
	MinLen   int     `json:"min_len,omitempty"`
	MaxLen   int     `json:"len_range,omitempty"`
}

func defaultFurjeConfig() *FurjeConfig {
	return &FurjeConfig{
		W1:       0.35,
		W2:       0.30,
		Freq1Min: 0.30,
		Freq1Max: 1.24,
		Freq2Min: 1.25,
		Freq2Max: 2.30,
		MinLen:   111,
		MaxLen:   333,
	}
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	fmt.Println("-- Choose mode: 0 - import link, 1 - export link, 2 - create new config")
	fmt.Println("[!] IMPORTANT: with default settings your configuration will not work normally")
	mode := prompt(scanner, "Enter 0, 1 or 2", "2")
	switch mode {
	case "0":
		handleImport(scanner)
	case "1":
		handleExport()
	case "2":
		handleCreate(scanner)
	default:
		fmt.Println("-- Invalid choice. Please enter 0, 1 or 2.")
	}
}

func handleImport(scanner *bufio.Scanner) {
	rawLink := prompt(scanner, "Paste your equa:// link", "")
	if rawLink == "" {
		fmt.Println("-- Error: empty link")
		return
	}
	defaultLocal := defaultSocksAddr
	if existing, err := loadExistingConfig(); err == nil && existing.SocksServer != "" {
		defaultLocal = existing.SocksServer
	}
	cfg, err := parseLink(rawLink, defaultLocal)
	if err != nil {
		fmt.Printf("-- Error parsing link: %v\n", err)
		return
	}
	cfg.SocksServer = prompt(scanner, "IP:Port of your SOCKS server", cfg.SocksServer)
	if err := validateHostPort(cfg.SocksServer); err != nil {
		fmt.Println("-- Error: SOCKS server must be in host:port format")
		return
	}
	if err := saveConfig(cfg); err != nil {
		fmt.Println("-- Error saving config:", err)
		return
	}
	fmt.Println("-- Config successfully imported and saved to", configFileName)
}

func handleExport() {
	cfg, err := loadExistingConfig()
	if err != nil {
		fmt.Printf("-- Error reading %s: %v (run mode 2 first)\n", configFileName, err)
		return
	}
	if cfg.Server == "" || cfg.PreSharedKey == "" {
		fmt.Println("-- Error: config.json is incomplete")
		return
	}
	fmt.Println("-- Your link is ready")
	fmt.Printf("-- %s\n", createLink(cfg))
}

func handleCreate(scanner *bufio.Scanner) {
	paddingParams := defaultFurjeConfig()
	if prompt(scanner, "Custom padding parameters (0 - skip, 1 - customize)", "0") == "1" {
		paddingParams = promptFurjeConfig(scanner, paddingParams)
	}
	label, psk, err := generateRandomSecrets(defaultLabelBytes, defaultPSKBytes)
	if err != nil {
		fmt.Println("-- Error generating secrets:", err)
		return
	}
	cfg := Config{
		Server:        defaultServerAddr,
		SocksServer:   defaultSocksAddr,
		ServerName:    defaultServerName,
		Label:         label,
		PreSharedKey:  psk,
		PaddingParams: paddingParams,
		Fingerprint:   "firefox",
	}
	fmt.Println("-- Config settings")
	cfg.Server = prompt(scanner, "IP:Port of your server", cfg.Server)
	if err := validateHostPort(cfg.Server); err != nil {
		fmt.Println("-- Error: server must be in host:port format (use [ipv6]:port for IPv6)")
		return
	}
	cfg.SocksServer = prompt(scanner, "IP:Port of your SOCKS server", cfg.SocksServer)
	if err := validateHostPort(cfg.SocksServer); err != nil {
		fmt.Println("-- Error: SOCKS server must be in host:port format")
		return
	}
	cfg.ServerName = prompt(scanner, "Server Name Indication", cfg.ServerName)
	finger := prompt(scanner, "JA3/JA4 fingerprint", "firefox")
	cfg.Fingerprint = finger
	if err := saveConfig(cfg); err != nil {
		fmt.Println("-- Error saving config:", err)
		return
	}
	fmt.Println("-- Your link is ready")
	fmt.Printf("-- %s\n", createLink(cfg))
}

func validatePaddingBounds(minLen, maxLen int) error {
	if minLen < 0 || maxLen <= minLen {
		return fmt.Errorf("invalid padding bounds: min_len=%d, max_len=%d", minLen, maxLen)
	}
	return nil
}

func promptFurjeConfig(scanner *bufio.Scanner, base *FurjeConfig) *FurjeConfig {
	cfg := *base
	cfg.W1 = promptFloat(scanner, "w1", cfg.W1)
	cfg.W2 = promptFloat(scanner, "w2", cfg.W2)
	cfg.Freq1Min = promptFloat(scanner, "freq1_min", cfg.Freq1Min)
	cfg.Freq1Max = promptFloat(scanner, "freq1_max", cfg.Freq1Max)
	cfg.Freq2Min = promptFloat(scanner, "freq2_min", cfg.Freq2Min)
	cfg.Freq2Max = promptFloat(scanner, "freq2_max", cfg.Freq2Max)
	cfg.MinLen = promptInt(scanner, "min_len", cfg.MinLen)
	cfg.MaxLen = promptInt(scanner, "max_len", cfg.MaxLen)
	return &cfg
}

func promptFloat(scanner *bufio.Scanner, name string, current float64) float64 {
	raw := prompt(scanner, name, strconv.FormatFloat(current, 'g', -1, 64))
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return current
	}
	return v
}

func promptInt(scanner *bufio.Scanner, name string, current int) int {
	raw := prompt(scanner, name, strconv.Itoa(current))
	v, err := strconv.Atoi(raw)
	if err != nil {
		return current
	}
	return v
}

func validateHostPort(addr string) error {
	_, _, err := net.SplitHostPort(addr)
	return err
}

func generateRandomSecrets(labelLen, pskLen int) (string, string, error) {
	lblBytes := make([]byte, labelLen)
	if _, err := rand.Read(lblBytes); err != nil {
		return "", "", err
	}
	pskBytes := make([]byte, pskLen)
	if _, err := rand.Read(pskBytes); err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(lblBytes),
		base64.RawURLEncoding.EncodeToString(pskBytes),
		nil
}

func loadExistingConfig() (Config, error) {
	data, err := os.ReadFile(configFileName)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func saveConfig(cfg Config) error {
	data, err := json.MarshalIndent(cfg, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(configFileName, data, 0o600)
}

func createLink(cfg Config) string {
	u := url.URL{
		Scheme: "equa",
		User:   url.User(cfg.PreSharedKey),
		Host:   cfg.Server,
	}
	q := u.Query()
	q.Set("sni", cfg.ServerName)
	q.Set("lbl", cfg.Label)
	if cfg.Fingerprint != "" {
		q.Set("fp", cfg.Fingerprint)
	}
	if pp := encodeFurje(cfg.PaddingParams); pp != "" {
		q.Set("pp", pp)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func parseLink(rawURI, defaultLocalhost string) (Config, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return Config{}, fmt.Errorf("invalid URI: %w", err)
	}
	if u.Scheme != "equa" {
		return Config{}, fmt.Errorf("unsupported scheme: %s (expected equa)", u.Scheme)
	}

	psk := u.User.Username()
	if psk == "" {
		return Config{}, errors.New("missing sharedkey in URI")
	}
	rawPSK, err := base64.RawURLEncoding.DecodeString(psk)
	if err != nil || len(rawPSK) != defaultPSKBytes {
		return Config{}, errors.New("invalid sharedkey: expected 32 bytes base64url")
	}
	if u.Host == "" {
		return Config{}, errors.New("missing server address in URI")
	}
	if err := validateHostPort(u.Host); err != nil {
		return Config{}, fmt.Errorf("invalid server address in URI (expected host:port): %w", err)
	}
	q := u.Query()
	sni := q.Get("sni")
	if sni == "" {
		sni = u.Hostname()
	}
	lbl := q.Get("lbl")
	if lbl == "" {
		return Config{}, errors.New("missing label in URI")
	}
	fingerprint := q.Get("fp")
	if fingerprint == "" {
		fingerprint = "firefox"
	}
	var paddingParams *FurjeConfig
	if rawPP := q.Get("pp"); rawPP != "" {
		paddingParams, err = decodeFurje(rawPP)
		if err != nil {
			return Config{}, err
		}
	}
	return Config{
		Server:        u.Host,
		SocksServer:   defaultLocalhost,
		ServerName:    sni,
		Label:         lbl,
		PreSharedKey:  psk,
		Fingerprint:   fingerprint,
		PaddingParams: paddingParams,
	}, nil
}

func prompt(scanner *bufio.Scanner, question, currentDefault string) string {
	if currentDefault != "" {
		fmt.Printf("-- %s (default: %s)\n- ", question, currentDefault)
	} else {
		fmt.Printf("-- %s\n- ", question)
	}
	if scanner.Scan() {
		if input := strings.TrimSpace(scanner.Text()); input != "" {
			return input
		}
	}
	return currentDefault
}

func encodeFurje(f *FurjeConfig) string {
	if f == nil {
		return ""
	}
	return strings.Join([]string{
		strconv.FormatFloat(f.W1, 'g', -1, 64),
		strconv.FormatFloat(f.W2, 'g', -1, 64),
		strconv.FormatFloat(f.Freq1Min, 'g', -1, 64),
		strconv.FormatFloat(f.Freq1Max, 'g', -1, 64),
		strconv.FormatFloat(f.Freq2Min, 'g', -1, 64),
		strconv.FormatFloat(f.Freq2Max, 'g', -1, 64),
		strconv.Itoa(f.MinLen),
		strconv.Itoa(f.MaxLen),
	}, ",")
}

func decodeFurje(raw string) (*FurjeConfig, error) {
	parts := strings.Split(raw, ",")
	if len(parts) != 8 {
		return nil, errors.New("invalid pp parameter: expected 8 comma-separated values")
	}
	var vals [6]float64
	for i := range 6 {
		v, err := strconv.ParseFloat(parts[i], 64)
		if err != nil {
			return nil, fmt.Errorf("invalid float in pp at index %d: %w", i, err)
		}
		vals[i] = v
	}
	minLen, err := strconv.Atoi(parts[6])
	if err != nil {
		return nil, fmt.Errorf("invalid min_len in pp: %w", err)
	}
	maxLen, err := strconv.Atoi(parts[7])
	if err != nil {
		return nil, fmt.Errorf("invalid max_len in pp: %w", err)
	}
	if minLen < 0 || maxLen <= minLen {
		return nil, fmt.Errorf("invalid padding bounds: min_len=%d, max_len=%d", minLen, maxLen)
	}
	return &FurjeConfig{
		W1:       vals[0],
		W2:       vals[1],
		Freq1Min: vals[2],
		Freq1Max: vals[3],
		Freq2Min: vals[4],
		Freq2Max: vals[5],
		MinLen:   minLen,
		MaxLen:   maxLen,
	}, nil
}
