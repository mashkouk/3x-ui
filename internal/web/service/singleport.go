package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
	"github.com/mhsanaei/3x-ui/v3/internal/web/entity"
)

const (
	// singlePortStateKey stores the bookkeeping needed to apply and revert
	// single-port mode (managed inbound id, generated certificate paths and
	// the values that were temporarily replaced).
	singlePortStateKey = "singlePortState"
	// singlePortRemark is the remark of the automatically managed inbound.
	singlePortRemark = "Single Port (auto)"
)

// singlePortState is persisted as JSON in the settings table. It is not
// exposed through AllSetting because it contains internal bookkeeping only.
type singlePortState struct {
	InboundID int    `json:"inboundId,omitempty"`
	CertFile  string `json:"certFile,omitempty"`
	KeyFile   string `json:"keyFile,omitempty"`

	PrevWebListen string `json:"prevWebListen,omitempty"`
	BindWebListen bool   `json:"bindWebListen,omitempty"`
	PrevSubListen string `json:"prevSubListen,omitempty"`
	BindSubListen bool   `json:"bindSubListen,omitempty"`

	PrevWebCertFile string `json:"prevWebCertFile,omitempty"`
	PrevWebKeyFile  string `json:"prevWebKeyFile,omitempty"`
	ClearedWebTLS   bool   `json:"clearedWebTls,omitempty"`
	PrevSubCertFile string `json:"prevSubCertFile,omitempty"`
	PrevSubKeyFile  string `json:"prevSubKeyFile,omitempty"`
	ClearedSubTLS   bool   `json:"clearedSubTls,omitempty"`

	PrevSubURI      string `json:"prevSubURI,omitempty"`
	AutoSubURI      string `json:"autoSubURI,omitempty"`
	PrevSubJSONURI  string `json:"prevSubJsonURI,omitempty"`
	AutoSubJSONURI  string `json:"autoSubJsonURI,omitempty"`
	PrevSubClashURI string `json:"prevSubClashURI,omitempty"`
	AutoSubClashURI string `json:"autoSubClashURI,omitempty"`
}

func (s *SettingService) loadSinglePortState() *singlePortState {
	state := &singlePortState{}
	var setting model.Setting
	err := database.GetDB().Where("key = ?", singlePortStateKey).First(&setting).Error
	if err != nil {
		return state
	}
	if err := json.Unmarshal([]byte(setting.Value), state); err != nil {
		logger.Warning("single port: unable to parse saved state:", err)
		return &singlePortState{}
	}
	return state
}

func (s *SettingService) saveSinglePortState(state *singlePortState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return s.saveSetting(singlePortStateKey, string(data))
}

// ApplySinglePortMode reconciles the single-port configuration with the
// current settings. It is safe to call on every settings update: the managed
// inbound is updated in place and clients are preserved. The returned bool
// reports whether Xray has to be restarted.
func (s *SettingService) ApplySinglePortMode() (bool, error) {
	allSetting, err := s.GetAllSetting()
	if err != nil {
		return false, err
	}
	state := s.loadSinglePortState()
	if !allSetting.SinglePortEnable {
		return s.disableSinglePort(allSetting, state)
	}
	return s.enableSinglePort(allSetting, state)
}

func (s *SettingService) enableSinglePort(allSetting *entity.AllSetting, state *singlePortState) (bool, error) {
	if allSetting.SinglePort <= 0 || allSetting.SinglePort > 65535 {
		return false, common.NewError("single port: invalid port:", allSetting.SinglePort)
	}
	if allSetting.SinglePort == allSetting.WebPort {
		return false, common.NewErrorf("single port %d is already used by the panel; change the panel port first", allSetting.SinglePort)
	}
	if allSetting.SubEnable && allSetting.SinglePort == allSetting.SubPort {
		return false, common.NewErrorf("single port %d is already used by the subscription server; change the subscription port first", allSetting.SinglePort)
	}

	domain := singlePortDomain(allSetting)

	certFile := strings.TrimSpace(allSetting.SinglePortCertFile)
	keyFile := strings.TrimSpace(allSetting.SinglePortKeyFile)
	if (certFile == "") != (keyFile == "") {
		return false, common.NewError("single port: certificate and key files must be set together")
	}
	if certFile == "" {
		generatedCert, generatedKey, err := ensureSinglePortCertificate(domain)
		if err != nil {
			return false, err
		}
		certFile, keyFile = generatedCert, generatedKey
		if err := s.saveSetting("singlePortCertFile", certFile); err != nil {
			return false, err
		}
		if err := s.saveSetting("singlePortKeyFile", keyFile); err != nil {
			return false, err
		}
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return false, common.NewErrorf("single port: invalid certificate pair: %v", err)
	}

	inboundService := InboundService{}
	existing, err := s.findSinglePortInbound(inboundService, state.InboundID)
	if err != nil {
		return false, err
	}

	// The inbound must belong to a user, otherwise the panel hides it from
	// the inbound list and it cannot be edited.
	ownerID := singlePortOwnerID()

	settingsJSON, streamJSON, err := buildSinglePortInboundConfig(allSetting, existing, certFile, keyFile, domain)
	if err != nil {
		return false, err
	}
	sniffing := `{"enabled":false,"destOverride":["http","tls"],"metadataOnly":false,"routeOnly":false}`

	needRestart := false
	if existing == nil {
		inbound := &model.Inbound{
			UserId:         ownerID,
			Remark:         singlePortRemark,
			Enable:         true,
			Port:           allSetting.SinglePort,
			Protocol:       model.VLESS,
			Settings:       settingsJSON,
			StreamSettings: streamJSON,
			Sniffing:       sniffing,
		}
		created, _, err := inboundService.AddInbound(inbound)
		if err != nil {
			return false, common.NewErrorf("single port: cannot create inbound on port %d: %v", allSetting.SinglePort, err)
		}
		state.InboundID = created.Id
		needRestart = true
		logger.Infof("single port: created inbound #%d on port %d", created.Id, allSetting.SinglePort)
	} else {
		inbound := *existing
		changed := existing.Port != allSetting.SinglePort ||
			!singlePortJSONEqual(existing.Settings, settingsJSON) ||
			!singlePortJSONEqual(existing.StreamSettings, streamJSON) ||
			existing.Sniffing != sniffing ||
			existing.Listen != "" ||
			existing.Remark != singlePortRemark ||
			existing.UserId != ownerID

		inbound.UserId = ownerID
		inbound.Remark = singlePortRemark
		inbound.Enable = true
		inbound.Listen = ""
		inbound.Port = allSetting.SinglePort
		inbound.Protocol = model.VLESS
		inbound.Settings = settingsJSON
		inbound.StreamSettings = streamJSON
		inbound.Sniffing = sniffing

		if changed {
			updated, _, err := inboundService.UpdateInbound(&inbound)
			if err != nil {
				return false, common.NewErrorf("single port: cannot update inbound on port %d: %v", allSetting.SinglePort, err)
			}
			state.InboundID = updated.Id
			needRestart = true
			logger.Infof("single port: updated inbound #%d on port %d", updated.Id, allSetting.SinglePort)
		} else {
			state.InboundID = existing.Id
		}

		// UpdateInbound keeps the stored enable flag on operator edits, so a
		// disabled managed inbound has to be enabled through its own path.
		if !existing.Enable {
			if _, err := inboundService.SetInboundEnable(existing.Id, true); err != nil {
				return false, common.NewErrorf("single port: cannot enable inbound on port %d: %v", allSetting.SinglePort, err)
			}
			needRestart = true
			logger.Infof("single port: enabled inbound #%d on port %d", existing.Id, allSetting.SinglePort)
		}
	}

	// UpdateInbound does not touch UserId, so persist the owner explicitly.
	if state.InboundID > 0 && ownerID > 0 {
		if err := database.GetDB().Model(&model.Inbound{}).Where("id = ?", state.InboundID).Update("user_id", ownerID).Error; err != nil {
			return needRestart, err
		}
	}

	// The managed inbound stores its panel fallback directly in the inbound
	// settings. Drop any row-based fallbacks so the native fallback subsystem
	// cannot replace it and drop panel/subscription routing.
	if state.InboundID > 0 {
		if err := database.GetDB().Where("master_id = ?", state.InboundID).Delete(&model.InboundFallback{}).Error; err != nil {
			return needRestart, err
		}
	}

	restartPanel, err := s.applySinglePortListeners(allSetting, state)
	if err != nil {
		return needRestart, err
	}
	clearedTLS, err := s.applySinglePortPlainHTTP(allSetting, state)
	if err != nil {
		return needRestart, err
	}
	if restartPanel || clearedTLS {
		logger.Info("single port: restart the panel to apply the listener and TLS changes")
	}

	if err := s.applySinglePortSubscriptionURIs(allSetting, state, domain); err != nil {
		return needRestart, err
	}

	state.CertFile = certFile
	state.KeyFile = keyFile
	if err := s.saveSinglePortState(state); err != nil {
		return needRestart, err
	}
	return needRestart, nil
}

func (s *SettingService) disableSinglePort(allSetting *entity.AllSetting, state *singlePortState) (bool, error) {
	needRestart := false
	if state.InboundID > 0 {
		inboundService := InboundService{}
		inbound, err := inboundService.GetInbound(state.InboundID)
		if err == nil && inbound != nil && inbound.Enable {
			if _, err := inboundService.SetInboundEnable(state.InboundID, false); err != nil {
				return false, err
			}
			needRestart = true
			logger.Infof("single port: disabled inbound #%d", state.InboundID)
		}
	}

	if state.BindWebListen && allSetting.WebListen == "127.0.0.1" {
		if err := s.saveSetting("webListen", state.PrevWebListen); err != nil {
			return needRestart, err
		}
	}
	state.BindWebListen = false
	state.PrevWebListen = ""

	if state.BindSubListen && allSetting.SubListen == "127.0.0.1" {
		if err := s.saveSetting("subListen", state.PrevSubListen); err != nil {
			return needRestart, err
		}
	}
	state.BindSubListen = false
	state.PrevSubListen = ""

	if state.ClearedWebTLS && allSetting.WebCertFile == "" && allSetting.WebKeyFile == "" {
		if err := s.saveSetting("webCertFile", state.PrevWebCertFile); err != nil {
			return needRestart, err
		}
		if err := s.saveSetting("webKeyFile", state.PrevWebKeyFile); err != nil {
			return needRestart, err
		}
	}
	state.ClearedWebTLS = false
	state.PrevWebCertFile, state.PrevWebKeyFile = "", ""

	if state.ClearedSubTLS && allSetting.SubCertFile == "" && allSetting.SubKeyFile == "" {
		if err := s.saveSetting("subCertFile", state.PrevSubCertFile); err != nil {
			return needRestart, err
		}
		if err := s.saveSetting("subKeyFile", state.PrevSubKeyFile); err != nil {
			return needRestart, err
		}
	}
	state.ClearedSubTLS = false
	state.PrevSubCertFile, state.PrevSubKeyFile = "", ""

	restoreURI := func(key, previous, applied string) error {
		if applied == "" {
			return nil
		}
		current, err := s.getString(key)
		if err != nil {
			return err
		}
		if current == applied {
			return s.saveSetting(key, previous)
		}
		return nil
	}
	if err := restoreURI("subURI", state.PrevSubURI, state.AutoSubURI); err != nil {
		return needRestart, err
	}
	if err := restoreURI("subJsonURI", state.PrevSubJSONURI, state.AutoSubJSONURI); err != nil {
		return needRestart, err
	}
	if err := restoreURI("subClashURI", state.PrevSubClashURI, state.AutoSubClashURI); err != nil {
		return needRestart, err
	}
	state.PrevSubURI, state.AutoSubURI = "", ""
	state.PrevSubJSONURI, state.AutoSubJSONURI = "", ""
	state.PrevSubClashURI, state.AutoSubClashURI = "", ""

	if err := s.saveSinglePortState(state); err != nil {
		return needRestart, err
	}
	return needRestart, nil
}

// singlePortOwnerID returns the first panel user id. The managed inbound has
// to belong to a user, otherwise the panel hides it from the inbound list.
func singlePortOwnerID() int {
	user := model.User{}
	if err := database.GetDB().Model(&model.User{}).Order("id").First(&user).Error; err != nil {
		return 0
	}
	return user.Id
}

// findSinglePortInbound returns the managed inbound, first by the id stored in
// the state and then by remark (so a lost state can recover the inbound).
func (s *SettingService) findSinglePortInbound(inboundService InboundService, inboundID int) (*model.Inbound, error) {
	if inboundID > 0 {
		inbound, err := inboundService.GetInbound(inboundID)
		if err == nil && inbound != nil {
			if inbound.Protocol != model.VLESS {
				return nil, common.NewErrorf("single port: inbound #%d on port %d is not VLESS; move or delete it first", inbound.Id, inbound.Port)
			}
			return inbound, nil
		}
	}

	inbounds, err := inboundService.GetAllInbounds()
	if err != nil {
		return nil, err
	}
	for _, inbound := range inbounds {
		if inbound.Remark == singlePortRemark && inbound.Protocol == model.VLESS {
			return inbound, nil
		}
	}
	return nil, nil
}

func buildSinglePortInboundConfig(allSetting *entity.AllSetting, existing *model.Inbound, certFile, keyFile, domain string) (string, string, error) {
	clients := []any{}
	if existing != nil && strings.TrimSpace(existing.Settings) != "" {
		var oldSettings map[string]any
		if err := json.Unmarshal([]byte(existing.Settings), &oldSettings); err == nil {
			if rawClients, ok := oldSettings["clients"].([]any); ok && rawClients != nil {
				clients = rawClients
			}
		}
	}

	// Xray compares the fallback path with the request path exactly, so entries
	// such as "/sub/" never match "/sub/<subId>". Everything that is not a
	// VLESS request is therefore forwarded to the panel, whose handler routes
	// subscription paths to the subscription server.
	fallbacks := []map[string]any{
		{
			"dest": allSetting.WebPort,
			"xver": 0,
		},
	}

	inboundSettings := map[string]any{
		"clients":    clients,
		"decryption": "none",
		"fallbacks":  fallbacks,
	}
	tlsSettings := map[string]any{
		// The fallback forwards decrypted bytes as plain HTTP, so HTTP/2 must
		// not be advertised: the panel does not speak h2c.
		"alpn": []string{"http/1.1"},
		"certificates": []map[string]any{
			{"certificateFile": certFile, "keyFile": keyFile},
		},
	}
	if domain != "" {
		tlsSettings["serverName"] = domain
	}
	streamSettings := map[string]any{
		"network":     "tcp",
		"security":    "tls",
		"tlsSettings": tlsSettings,
	}

	settingsJSON, err := json.MarshalIndent(inboundSettings, "", "  ")
	if err != nil {
		return "", "", err
	}
	streamJSON, err := json.MarshalIndent(streamSettings, "", "  ")
	if err != nil {
		return "", "", err
	}
	return string(settingsJSON), string(streamJSON), nil
}

// singlePortJSONEqual compares two JSON documents regardless of formatting or
// key order. The inbound service rewrites settings when it stores clients, so
// a raw string comparison would update the managed inbound on every start.
func singlePortJSONEqual(left, right string) bool {
	if strings.TrimSpace(left) == strings.TrimSpace(right) {
		return true
	}
	var leftValue, rightValue any
	if err := json.Unmarshal([]byte(left), &leftValue); err != nil {
		return false
	}
	if err := json.Unmarshal([]byte(right), &rightValue); err != nil {
		return false
	}
	leftJSON, leftErr := json.Marshal(leftValue)
	rightJSON, rightErr := json.Marshal(rightValue)
	if leftErr != nil || rightErr != nil {
		return false
	}
	return string(leftJSON) == string(rightJSON)
}

// applySinglePortListeners binds the panel and subscription servers to
// loopback so the single port remains the only public listener. It returns
// true when the panel must be restarted for the change to take effect.
func (s *SettingService) applySinglePortListeners(allSetting *entity.AllSetting, state *singlePortState) (bool, error) {
	restartPanel := false
	bindLocal := allSetting.SinglePortBindLocal

	if bindLocal && allSetting.WebListen != "127.0.0.1" {
		if !state.BindWebListen {
			state.PrevWebListen = allSetting.WebListen
			state.BindWebListen = true
		}
		if err := s.saveSetting("webListen", "127.0.0.1"); err != nil {
			return false, err
		}
		restartPanel = true
	} else if !bindLocal && state.BindWebListen {
		if allSetting.WebListen == "127.0.0.1" {
			if err := s.saveSetting("webListen", state.PrevWebListen); err != nil {
				return false, err
			}
			restartPanel = true
		}
		state.BindWebListen = false
		state.PrevWebListen = ""
	}

	if allSetting.SubEnable {
		if bindLocal && allSetting.SubListen != "127.0.0.1" {
			if !state.BindSubListen {
				state.PrevSubListen = allSetting.SubListen
				state.BindSubListen = true
			}
			if err := s.saveSetting("subListen", "127.0.0.1"); err != nil {
				return false, err
			}
			restartPanel = true
		} else if !bindLocal && state.BindSubListen {
			if allSetting.SubListen == "127.0.0.1" {
				if err := s.saveSetting("subListen", state.PrevSubListen); err != nil {
					return false, err
				}
				restartPanel = true
			}
			state.BindSubListen = false
			state.PrevSubListen = ""
		}
	}

	return restartPanel, nil
}

// applySinglePortPlainHTTP clears the panel/subscription TLS settings when
// single-port mode takes over TLS. Fallback forwards decrypted bytes, so the
// local listeners must speak plain HTTP.
func (s *SettingService) applySinglePortPlainHTTP(allSetting *entity.AllSetting, state *singlePortState) (bool, error) {
	restartPanel := false
	if allSetting.WebCertFile != "" || allSetting.WebKeyFile != "" {
		state.PrevWebCertFile = allSetting.WebCertFile
		state.PrevWebKeyFile = allSetting.WebKeyFile
		state.ClearedWebTLS = true
		if err := s.saveSetting("webCertFile", ""); err != nil {
			return false, err
		}
		if err := s.saveSetting("webKeyFile", ""); err != nil {
			return false, err
		}
		restartPanel = true
		logger.Info("single port: cleared panel TLS settings; TLS is terminated on the single port")
	}

	if allSetting.SubCertFile != "" || allSetting.SubKeyFile != "" {
		state.PrevSubCertFile = allSetting.SubCertFile
		state.PrevSubKeyFile = allSetting.SubKeyFile
		state.ClearedSubTLS = true
		if err := s.saveSetting("subCertFile", ""); err != nil {
			return false, err
		}
		if err := s.saveSetting("subKeyFile", ""); err != nil {
			return false, err
		}
		restartPanel = true
		logger.Info("single port: cleared subscription TLS settings; TLS is terminated on the single port")
	}
	return restartPanel, nil
}

// applySinglePortSubscriptionURIs fills empty subscription URIs with the
// public single-port HTTPS URL so generated subscription links keep working
// when the subscription server itself only listens on loopback.
func (s *SettingService) applySinglePortSubscriptionURIs(allSetting *entity.AllSetting, state *singlePortState, domain string) error {
	if domain == "" {
		if allSetting.SubEnable {
			logger.Warning("single port: domain is empty, subscription links will not point to the single port")
		}
		return nil
	}

	apply := func(key string, enabled bool, current, path string) (string, string, error) {
		if !enabled || strings.TrimSpace(current) != "" {
			return "", "", nil
		}
		uri := singlePortBaseURL(domain, allSetting.SinglePort) + normalizeBasePath(path)
		if err := s.saveSetting(key, uri); err != nil {
			return "", "", err
		}
		return "", uri, nil
	}

	previous, applied, err := apply("subURI", allSetting.SubEnable, allSetting.SubURI, allSetting.SubPath)
	if err != nil {
		return err
	}
	if applied != "" {
		state.PrevSubURI = previous
		state.AutoSubURI = applied
	}

	previous, applied, err = apply("subJsonURI", allSetting.SubJsonEnable, allSetting.SubJsonURI, allSetting.SubJsonPath)
	if err != nil {
		return err
	}
	if applied != "" {
		state.PrevSubJSONURI = previous
		state.AutoSubJSONURI = applied
	}

	previous, applied, err = apply("subClashURI", allSetting.SubClashEnable, allSetting.SubClashURI, allSetting.SubClashPath)
	if err != nil {
		return err
	}
	if applied != "" {
		state.PrevSubClashURI = previous
		state.AutoSubClashURI = applied
	}

	return nil
}

func singlePortDomain(allSetting *entity.AllSetting) string {
	for _, candidate := range []string{allSetting.SinglePortDomain, allSetting.WebDomain, allSetting.SubDomain} {
		if domain := singlePortNormalizeDomain(candidate); domain != "" {
			return domain
		}
	}
	return ""
}

func singlePortNormalizeDomain(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if parsed, err := url.Parse(raw); err == nil {
			raw = parsed.Hostname()
		}
	}
	raw = strings.TrimSuffix(raw, "/")
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	return strings.Trim(raw, "[]")
}

func singlePortBaseURL(domain string, port int) string {
	if port == 443 {
		return "https://" + domain
	}
	return fmt.Sprintf("https://%s:%d", domain, port)
}

// ensureSinglePortCertificate generates a self-signed certificate for the
// single-port TLS inbound when the operator did not provide one. The
// certificate is reused until it expires or no longer covers the domain.
func ensureSinglePortCertificate(domain string) (string, string, error) {
	dir := filepath.Join(config.GetDBFolderPath(), "single-port")
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	if valid, _ := singlePortCertificateValid(certPath, keyPath, domain); valid {
		return certPath, keyPath, nil
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", common.NewErrorf("single port: cannot create certificate folder: %v", err)
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}

	commonName := "3x-ui single port"
	if domain != "" {
		commonName = domain
	}
	template := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"3x-ui"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if domain != "" {
		if ip := net.ParseIP(domain); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, domain)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return "", "", err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if certPEM == nil || keyPEM == nil {
		return "", "", common.NewError("single port: cannot encode generated certificate")
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", err
	}
	logger.Infof("single port: generated self-signed certificate for %q at %s", domain, certPath)
	return certPath, keyPath, nil
}

func singlePortCertificateValid(certPath, keyPath, domain string) (bool, error) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(pair.Certificate) == 0 {
		return false, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false, err
	}
	if time.Now().Add(24 * time.Hour).After(leaf.NotAfter) {
		return false, nil
	}
	if domain == "" {
		return true, nil
	}
	if ip := net.ParseIP(domain); ip != nil {
		for _, candidate := range leaf.IPAddresses {
			if candidate.Equal(ip) {
				return true, nil
			}
		}
		return false, nil
	}
	for _, candidate := range leaf.DNSNames {
		if strings.EqualFold(candidate, domain) {
			return true, nil
		}
	}
	return false, nil
}
