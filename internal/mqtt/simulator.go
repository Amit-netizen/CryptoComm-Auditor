// Package mqtt simulates a device-to-cloud MQTT session over TLS,
// demonstrating MitM defense via certificate pinning and strict CA validation.
package mqtt

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"os"
	"time"
)

// DevicePayload is a mock IoT telemetry message
type DevicePayload struct {
	DeviceID    string    `json:"device_id"`
	Timestamp   time.Time `json:"timestamp"`
	Temperature float64   `json:"temperature_c"`
	Humidity    float64   `json:"humidity_pct"`
	Firmware    string    `json:"firmware_version"`
	Sequence    int       `json:"seq"`
}

// SimResult captures the outcome of a simulated publish attempt
type SimResult struct {
	Attempt       int           `json:"attempt"`
	Scenario      string        `json:"scenario"`
	Success       bool          `json:"success"`
	ErrorMsg      string        `json:"error,omitempty"`
	BytesSent     int           `json:"bytes_sent,omitempty"`
	Latency       time.Duration `json:"latency_ms"`
	TLSVersion    string        `json:"tls_version,omitempty"`
	CipherSuite   string        `json:"cipher_suite,omitempty"`
	PinningActive bool          `json:"cert_pinning_active"`
}

// Simulator drives mock MQTT-over-TLS sessions
type Simulator struct {
	BrokerHost  string
	BrokerPort  int
	CAPool      *x509.CertPool
	PinnedCerts []string // SHA-256 fingerprints of trusted server certs
	ClientCert  *tls.Certificate
	Timeout     time.Duration
	Verbose     bool
}

// NewSimulator creates a Simulator targeting host:port
func NewSimulator(host string, port int, timeout time.Duration) *Simulator {
	return &Simulator{
		BrokerHost: host,
		BrokerPort: port,
		CAPool:     x509.NewCertPool(),
		Timeout:    timeout,
	}
}

// LoadCA appends a PEM CA certificate to the trusted pool
func (s *Simulator) LoadCA(pemPath string) error {
	pem, err := os.ReadFile(pemPath)
	if err != nil {
		return fmt.Errorf("reading CA file: %w", err)
	}
	if !s.CAPool.AppendCertsFromPEM(pem) {
		return fmt.Errorf("failed to parse CA certificate from %s", pemPath)
	}
	return nil
}

// LoadClientCert loads a mutual-TLS client certificate
func (s *Simulator) LoadClientCert(certPath, keyPath string) error {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("loading client cert/key: %w", err)
	}
	s.ClientCert = &cert
	return nil
}

// buildTLSConfig constructs a TLS config for a named scenario
func (s *Simulator) buildTLSConfig(scenario string) *tls.Config {
	cfg := &tls.Config{
		ServerName: s.BrokerHost,
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}

	switch scenario {
	case "valid":
		if s.CAPool != nil {
			cfg.RootCAs = s.CAPool
		}
		if s.ClientCert != nil {
			cfg.Certificates = []tls.Certificate{*s.ClientCert}
		}
	case "mitm_simulation":
		// Simulates a misconfigured device that skips cert validation
		cfg.InsecureSkipVerify = true //nolint:gosec
	case "cert_pinning":
		if s.CAPool != nil {
			cfg.RootCAs = s.CAPool
		}
		// Attach a VerifyConnection hook for cert pinning
		pinnedCerts := s.PinnedCerts
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(pinnedCerts) == 0 {
				return nil
			}
			for _, cert := range cs.PeerCertificates {
				fp := certFingerprint(cert)
				for _, pin := range pinnedCerts {
					if fp == pin {
						return nil
					}
				}
			}
			return fmt.Errorf("certificate pinning FAILED: server cert does not match any pinned fingerprint")
		}
	case "expired_ca":
		cfg.RootCAs = x509.NewCertPool() // empty pool
	}

	return cfg
}

// RunScenario executes a named simulation scenario and returns the result
func (s *Simulator) RunScenario(scenarioName string, seqNum int) SimResult {
	start := time.Now()
	result := SimResult{
		Attempt:       seqNum,
		Scenario:      scenarioName,
		PinningActive: len(s.PinnedCerts) > 0,
	}

	payload := s.generatePayload(seqNum)
	data, _ := json.Marshal(payload)

	target := fmt.Sprintf("%s:%d", s.BrokerHost, s.BrokerPort)
	tlsCfg := s.buildTLSConfig(scenarioName)

	dialer := &net.Dialer{Timeout: s.Timeout}
	rawConn, err := dialer.Dial("tcp", target)
	if err != nil {
		result.ErrorMsg = fmt.Sprintf("TCP connect failed: %v", err)
		result.Latency = time.Since(start)
		return result
	}
	defer rawConn.Close()

	tlsConn := tls.Client(rawConn, tlsCfg)
	tlsConn.SetDeadline(time.Now().Add(s.Timeout))

	if err := tlsConn.Handshake(); err != nil {
		result.ErrorMsg = fmt.Sprintf("TLS handshake failed: %v", err)
		result.Latency = time.Since(start)
		return result
	}

	state := tlsConn.ConnectionState()
	result.TLSVersion = tlsVersionName(state.Version)
	result.CipherSuite = tls.CipherSuiteName(state.CipherSuite)

	// Simulate MQTT PUBLISH packet (simplified framing)
	mqttMsg := buildMQTTPublish("devices/sensor01/telemetry", data)
	n, err := tlsConn.Write(mqttMsg)
	if err != nil {
		result.ErrorMsg = fmt.Sprintf("write failed: %v", err)
	} else {
		result.Success = true
		result.BytesSent = n
	}

	result.Latency = time.Since(start)
	return result
}

func (s *Simulator) generatePayload(seq int) DevicePayload {
	return DevicePayload{
		DeviceID:    "sensor-device-001",
		Timestamp:   time.Now().UTC(),
		Temperature: 22.0 + rand.Float64()*5,
		Humidity:    45.0 + rand.Float64()*20,
		Firmware:    "v2.3.1",
		Sequence:    seq,
	}
}

// buildMQTTPublish constructs a minimal MQTT PUBLISH packet
func buildMQTTPublish(topic string, payload []byte) []byte {
	topicBytes := []byte(topic)
	topicLen := len(topicBytes)
	totalPayloadLen := 2 + topicLen + len(payload)
	pkt := make([]byte, 0, 2+totalPayloadLen)
	pkt = append(pkt, 0x30) // PUBLISH, QoS 0
	pkt = append(pkt, byte(totalPayloadLen))
	pkt = append(pkt, byte(topicLen>>8), byte(topicLen))
	pkt = append(pkt, topicBytes...)
	pkt = append(pkt, payload...)
	return pkt
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func certFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}
