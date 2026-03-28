package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Config holds the application configuration.
type Config struct {
	Listen     int                `json:"listen"`
	AdminToken string             `json:"admin_token"`
	Tokens     map[string][]string `json:"tokens"` // token -> list of allowed ports
}

// TrafficData is a map of port -> PortTraffic, matching the traffic_data.json structure.
type TrafficData map[string]PortTraffic

// PortTraffic represents per-port traffic info from traffic_data.json.
type PortTraffic struct {
	InBytes  int64 `json:"input"`
	OutBytes int64 `json:"output"`
}

// DogConfig represents /etc/port-traffic-dog/config.json
type DogConfig struct {
	Global struct {
		BillingMode string `json:"billing_mode"`
	} `json:"global"`
	Ports map[string]DogPortConfig `json:"ports"`
}

type DogPortConfig struct {
	BillingMode string `json:"billing_mode"`
	Quota       struct {
		Enabled      bool   `json:"enabled"`
		MonthlyLimit string `json:"monthly_limit"`
	} `json:"quota"`
}

// PortQueryResponse is the API response for a single port query.
type PortQueryResponse struct {
	Upload   string `json:"上行"`
	Download string `json:"下行"`
	Total    string `json:"总共"`
	Remain   string `json:"剩余,omitempty"`
}

const (
	trafficDataPath = "/etc/port-traffic-dog/traffic_data.json"
	dogConfigPath   = "/etc/port-traffic-dog/config.json"
	nftCounterTable = "port_traffic_monitor"
)

var (
	cfg            Config
	configPath     string
	tokensFilePath string
)

func main() {
	flag.StringVar(&configPath, "config", "/etc/traffic-query-api/config.json", "path to config file")
	flag.Parse()

	if err := loadConfig(configPath); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	if cfg.AdminToken == "" {
		log.Fatal("admin_token must not be empty in config")
	}
	if cfg.Listen == 0 {
		cfg.Listen = 9876
	}
	if cfg.Tokens == nil {
		cfg.Tokens = make(map[string][]string)
	}

	// tokens.txt sits next to the binary
	exe, _ := os.Executable()
	tokensFilePath = filepath.Join(filepath.Dir(exe), "tokens.txt")
	saveTokensFile()

	http.HandleFunc("/api/traffic", handleTrafficQuery)
	http.HandleFunc("/api/traffic/all", handleTrafficAll)
	http.HandleFunc("/api/admin/token/generate", adminAuth(handleGenerateToken))
	http.HandleFunc("/api/admin/token/list", adminAuth(handleListTokens))
	http.HandleFunc("/api/admin/token/delete", adminAuth(handleDeleteToken))

	addr := fmt.Sprintf(":%d", cfg.Listen)
	log.Printf("Traffic Query API listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}

func loadConfig(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	return json.Unmarshal(data, &cfg)
}

func saveConfig() error {
	data, err := json.MarshalIndent(cfg, "", "    ")
	if err != nil {
		return err
	}
	return os.WriteFile(configPath, data, 0600)
}

// saveTokensFile writes admin token and all user tokens to tokens.txt next to the binary.
func saveTokensFile() {
	var b strings.Builder
	b.WriteString("=== Admin Token ===\n")
	b.WriteString(cfg.AdminToken + "\n\n")
	b.WriteString("=== User Tokens ===\n")
	for token, ports := range cfg.Tokens {
		b.WriteString(fmt.Sprintf("Port: %-10s Token: %s\n", strings.Join(ports, ","), token))
		b.WriteString(fmt.Sprintf("URL:  http://HOST:%d/api/traffic?port=%s&token=%s\n\n", cfg.Listen, ports[0], token))
	}
	if err := os.WriteFile(tokensFilePath, []byte(b.String()), 0600); err != nil {
		log.Printf("Warning: failed to save tokens file: %v", err)
	}
}

// extractToken gets token from query param or Authorization header.
func extractToken(r *http.Request) string {
	token := r.URL.Query().Get("token")
	if token == "" {
		auth := r.Header.Get("Authorization")
		token = strings.TrimPrefix(auth, "Bearer ")
	}
	return token
}

// resolveAllowedPorts returns the list of ports a token is allowed to query.
// Returns nil if token is invalid. Returns ["*"] for admin token.
func resolveAllowedPorts(token string) []string {
	if subtle.ConstantTimeCompare([]byte(token), []byte(cfg.AdminToken)) == 1 {
		return []string{"*"}
	}
	ports, ok := cfg.Tokens[token]
	if ok {
		return ports
	}
	return nil
}

func isPortAllowed(allowed []string, port string) bool {
	for _, p := range allowed {
		if p == "*" || p == port {
			return true
		}
	}
	return false
}

// adminAuth checks the admin token.
func adminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := extractToken(r)
		if subtle.ConstantTimeCompare([]byte(token), []byte(cfg.AdminToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized, admin token required"})
			return
		}
		next(w, r)
	}
}

// handleTrafficQuery handles GET /api/traffic?port=8080&token=xxx
func handleTrafficQuery(w http.ResponseWriter, r *http.Request) {
	token := extractToken(r)
	allowed := resolveAllowedPorts(token)
	if allowed == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	portStr := r.URL.Query().Get("port")
	if portStr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing 'port' parameter"})
		return
	}

	if !isPortAllowed(allowed, portStr) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("no permission to query port %s", portStr)})
		return
	}

	resp, err := getPortTraffic(portStr)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if resp == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("port %s not found", portStr)})
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleTrafficAll handles GET /api/traffic/all?token=xxx
// Admin sees all ports, regular token sees only its allowed ports.
func handleTrafficAll(w http.ResponseWriter, r *http.Request) {
	token := extractToken(r)
	allowed := resolveAllowedPorts(token)
	if allowed == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	all, err := getAllTraffic()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	// Filter by allowed ports
	filtered := make(map[string]PortQueryResponse)
	for port, item := range all {
		if isPortAllowed(allowed, port) {
			filtered[port] = item
		}
	}

	writeJSON(w, http.StatusOK, filtered)
}

// handleGenerateToken handles POST /api/admin/token/generate?token=ADMIN&ports=8080,8443
func handleGenerateToken(w http.ResponseWriter, r *http.Request) {
	portsStr := r.URL.Query().Get("ports")
	if portsStr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing 'ports' parameter, e.g. ports=8080,8443"})
		return
	}

	ports := strings.Split(portsStr, ",")
	for i := range ports {
		ports[i] = strings.TrimSpace(ports[i])
	}

	newToken, err := generateRandomToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate token"})
		return
	}

	cfg.Tokens[newToken] = ports
	if err := saveConfig(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save config"})
		return
	}
	saveTokensFile()

	writeJSON(w, http.StatusOK, map[string]any{
		"token": newToken,
		"ports": ports,
	})
}

// handleListTokens handles GET /api/admin/token/list?token=ADMIN
func handleListTokens(w http.ResponseWriter, r *http.Request) {
	type tokenInfo struct {
		Token string   `json:"token"`
		Ports []string `json:"ports"`
	}
	var list []tokenInfo
	for t, ports := range cfg.Tokens {
		list = append(list, tokenInfo{Token: t, Ports: ports})
	}
	writeJSON(w, http.StatusOK, list)
}

// handleDeleteToken handles DELETE /api/admin/token/delete?token=ADMIN&delete=TARGET_TOKEN
func handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("delete")
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing 'delete' parameter"})
		return
	}

	if _, ok := cfg.Tokens[target]; !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "token not found"})
		return
	}

	delete(cfg.Tokens, target)
	if err := saveConfig(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save config"})
		return
	}
	saveTokensFile()

	writeJSON(w, http.StatusOK, map[string]string{"message": "token deleted"})
}

func generateRandomToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// --- Traffic data reading ---

func getPortTraffic(port string) (*PortQueryResponse, error) {
	if resp, err := getNftCounters(port); err == nil && resp != nil {
		return resp, nil
	}
	return getFromDataFile(port)
}

func getNftCounters(port string) (*PortQueryResponse, error) {
	out, err := exec.Command("nft", "-j", "list", "counters").Output()
	if err != nil {
		return nil, err
	}

	var nftData struct {
		Nftables []json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(out, &nftData); err != nil {
		return nil, err
	}

	var inBytes, outBytes int64
	found := false

	for _, raw := range nftData.Nftables {
		var item map[string]json.RawMessage
		if err := json.Unmarshal(raw, &item); err != nil {
			continue
		}
		counterRaw, ok := item["counter"]
		if !ok {
			continue
		}
		var counter struct {
			Name  string `json:"name"`
			Bytes int64  `json:"bytes"`
		}
		if err := json.Unmarshal(counterRaw, &counter); err != nil {
			continue
		}

		if counter.Name == "port_"+port+"_in" {
			inBytes = counter.Bytes
			found = true
		} else if counter.Name == "port_"+port+"_out" {
			outBytes = counter.Bytes
			found = true
		}
	}

	if !found {
		return nil, nil
	}

	total := inBytes + outBytes
	resp := &PortQueryResponse{
		Upload:   humanSize(inBytes),
		Download: humanSize(outBytes),
		Total:    humanSize(total),
	}
	fillRemain(resp, port, inBytes, outBytes)
	return resp, nil
}

func getFromDataFile(port string) (*PortQueryResponse, error) {
	data, err := os.ReadFile(trafficDataPath)
	if err != nil {
		return nil, fmt.Errorf("read traffic data: %w", err)
	}

	var td TrafficData
	if err := json.Unmarshal(data, &td); err != nil {
		return nil, fmt.Errorf("parse traffic data: %w", err)
	}

	pt, ok := td[port]
	if !ok {
		return nil, nil
	}

	total := pt.InBytes + pt.OutBytes
	resp := &PortQueryResponse{
		Upload:   humanSize(pt.OutBytes),
		Download: humanSize(pt.InBytes),
		Total:    humanSize(total),
	}
	fillRemain(resp, port, pt.InBytes, pt.OutBytes)
	return resp, nil
}

func getAllTraffic() (map[string]PortQueryResponse, error) {
	results, err := getAllNftCounters()
	if err == nil && len(results) > 0 {
		return results, nil
	}

	data, err := os.ReadFile(trafficDataPath)
	if err != nil {
		return nil, fmt.Errorf("read traffic data: %w", err)
	}

	var td TrafficData
	if err := json.Unmarshal(data, &td); err != nil {
		return nil, fmt.Errorf("parse traffic data: %w", err)
	}

	resp := make(map[string]PortQueryResponse)
	for port, pt := range td {
		total := pt.InBytes + pt.OutBytes
		r := PortQueryResponse{
			Upload:   humanSize(pt.InBytes),
			Download: humanSize(pt.OutBytes),
			Total:    humanSize(total),
		}
		fillRemain(&r, port, pt.InBytes, pt.OutBytes)
		resp[port] = r
	}
	return resp, nil
}

func getAllNftCounters() (map[string]PortQueryResponse, error) {
	out, err := exec.Command("nft", "-j", "list", "counters").Output()
	if err != nil {
		return nil, err
	}

	var nftData struct {
		Nftables []json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(out, &nftData); err != nil {
		return nil, err
	}

	type portBytes struct{ in, out int64 }
	portMap := make(map[string]*portBytes)

	for _, raw := range nftData.Nftables {
		var item map[string]json.RawMessage
		if err := json.Unmarshal(raw, &item); err != nil {
			continue
		}
		counterRaw, ok := item["counter"]
		if !ok {
			continue
		}
		var counter struct {
			Name  string `json:"name"`
			Bytes int64  `json:"bytes"`
		}
		if err := json.Unmarshal(counterRaw, &counter); err != nil {
			continue
		}

		if !strings.HasPrefix(counter.Name, "port_") {
			continue
		}
		rest := strings.TrimPrefix(counter.Name, "port_")
		var port, dir string
		if strings.HasSuffix(rest, "_in") {
			port = strings.TrimSuffix(rest, "_in")
			dir = "in"
		} else if strings.HasSuffix(rest, "_out") {
			port = strings.TrimSuffix(rest, "_out")
			dir = "out"
		} else {
			continue
		}

		if portMap[port] == nil {
			portMap[port] = &portBytes{}
		}
		if dir == "in" {
			portMap[port].in = counter.Bytes
		} else {
			portMap[port].out = counter.Bytes
		}
	}

	results := make(map[string]PortQueryResponse)
	for port, pb := range portMap {
		total := pb.in + pb.out
		r := PortQueryResponse{
			Upload:   humanSize(pb.in),
			Download: humanSize(pb.out),
			Total:    humanSize(total),
		}
		fillRemain(&r, port, pb.in, pb.out)
		results[port] = r
	}
	return results, nil
}

func humanSize(b int64) string {
	const (
		MB = 1024 * 1024
		GB = 1024 * 1024 * 1024
	)
	if b >= GB {
		return strconv.FormatFloat(float64(b)/float64(GB), 'f', 2, 64) + " GB"
	}
	return strconv.FormatFloat(float64(b)/float64(MB), 'f', 2, 64) + " MB"
}

// loadDogConfig reads the port-traffic-dog config to get quota info.
func loadDogConfig() (*DogConfig, error) {
	data, err := os.ReadFile(dogConfigPath)
	if err != nil {
		return nil, err
	}
	var dc DogConfig
	if err := json.Unmarshal(data, &dc); err != nil {
		return nil, err
	}
	return &dc, nil
}

// parseSizeToBytes parses "10GB", "500MB", "2TB" etc. to bytes.
func parseSizeToBytes(s string) int64 {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" || s == "UNLIMITED" {
		return 0
	}
	// Order matters: check longer suffixes first to avoid "B" matching "GB".
	suffixes := []struct {
		suffix string
		mult   int64
	}{
		{"TB", 1024 * 1024 * 1024 * 1024},
		{"GB", 1024 * 1024 * 1024},
		{"MB", 1024 * 1024},
		{"KB", 1024},
		{"B", 1},
	}
	for _, s2 := range suffixes {
		if strings.HasSuffix(s, s2.suffix) {
			numStr := strings.TrimSuffix(s, s2.suffix)
			val, err := strconv.ParseFloat(numStr, 64)
			if err != nil {
				continue
			}
			return int64(val * float64(s2.mult))
		}
	}
	return 0
}

// getPortQuotaBytes returns the monthly quota in bytes for a port, 0 if no quota.
func getPortQuotaBytes(port string) int64 {
	dc, err := loadDogConfig()
	if err != nil {
		return 0
	}
	pc, ok := dc.Ports[port]
	if !ok || !pc.Quota.Enabled {
		return 0
	}
	return parseSizeToBytes(pc.Quota.MonthlyLimit)
}

// getBillingMode returns the billing mode for a port ("double" or "single").
func getBillingMode(port string) string {
	dc, err := loadDogConfig()
	if err != nil {
		return "double"
	}
	pc, ok := dc.Ports[port]
	if ok && pc.BillingMode != "" {
		return pc.BillingMode
	}
	if dc.Global.BillingMode != "" {
		return dc.Global.BillingMode
	}
	return "double"
}

// calcUsage calculates used bytes based on billing mode.
func calcUsage(inBytes, outBytes int64, billingMode string) int64 {
	if billingMode == "single" {
		return outBytes
	}
	return inBytes + outBytes
}

// fillRemain sets the Remain field on a PortQueryResponse if quota is configured.
func fillRemain(resp *PortQueryResponse, port string, inBytes, outBytes int64) {
	quota := getPortQuotaBytes(port)
	if quota <= 0 {
		return
	}
	mode := getBillingMode(port)
	used := calcUsage(inBytes, outBytes, mode)
	remain := quota - used
	if remain < 0 {
		remain = 0
	}
	resp.Remain = humanSize(remain)
}

func writeJSON(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(data)
}
