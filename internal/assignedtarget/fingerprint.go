package assignedtarget

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"pwnix/internal/domain"
)

const (
	fingerprintTimeout       = 4 * time.Second
	fingerprintDialTimeout   = 3 * time.Second
	fingerprintMaxBanner     = 4096
	fingerprintHTTPBodyLimit = 4096
)

func fingerprintErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrFingerprintUnavailable) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrFingerprintUnavailable, err)
}

func dialBounded(ctx context.Context, host string, port int) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	d := net.Dialer{Timeout: fingerprintDialTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(fingerprintTimeout)
	if ddl, ok := ctx.Deadline(); ok && ddl.Before(deadline) {
		deadline = ddl
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func observeTLSCertSHA256(ctx context.Context, ep domain.AssignedTargetEndpoint) (string, error) {
	conn, err := dialBounded(ctx, ep.Host, ep.Port)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true, // identity is verified by the pinned cert hash
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "", err
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", errors.New("no peer certificate presented")
	}
	sum := sha256.Sum256(state.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}

func observeHTTPBannerSHA256(ctx context.Context, ep domain.AssignedTargetEndpoint) (string, error) {
	scheme := "http"
	if ep.Protocol == "https" || (ep.Protocol == "winrm" && ep.Port == 5986) {
		scheme = "https"
	}
	path := "/"
	if ep.Protocol == "winrm" {
		path = "/wsman"
	}
	target := scheme + "://" + net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)) + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	req.Host = ep.Host
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: fingerprintDialTimeout}
			return d.DialContext(dctx, network, addr)
		},
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   fingerprintTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, fingerprintHTTPBodyLimit))
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "http_banner_v1\nstatus=%d\npath=%s\n", resp.StatusCode, path)
	for _, name := range []string{
		"Allow", "Content-Type", "Location", "Server",
		"WWW-Authenticate", "X-Frame-Options", "X-Powered-By",
	} {
		values := resp.Header.Values(name)
		normalized := make([]string, 0, len(values))
		for _, v := range values {
			normalized = append(normalized, strings.TrimSpace(v))
		}
		fmt.Fprintf(&b, "header:%s=%s\n", strings.ToLower(name), strings.Join(normalized, ","))
	}
	b.WriteString("body=")
	b.Write(body)
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:]), nil
}

var errSSHProbeHostKeyCaptured = errors.New("ssh probe host key captured")

func observeSSHHostkeySHA256(ctx context.Context, ep domain.AssignedTargetEndpoint) (string, error) {
	conn, err := dialBounded(ctx, ep.Host, ep.Port)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	var hostKey []byte
	cfg := &ssh.ClientConfig{
		User: "pwnix-probe",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if key != nil {
				hostKey = append([]byte(nil), key.Marshal()...)
			}
			return errSSHProbeHostKeyCaptured
		},
		Timeout: fingerprintDialTimeout,
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(conn, net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)), cfg)
	if clientConn != nil {
		_ = clientConn.Close()
	}
	_ = chans
	_ = reqs
	if len(hostKey) == 0 {
		return "", fmt.Errorf("ssh host key handshake failed: %v", err)
	}
	sum := sha256.Sum256(hostKey)
	return hex.EncodeToString(sum[:]), nil
}

func observeSSHBannerSHA256(ctx context.Context, ep domain.AssignedTargetEndpoint) (string, error) {
	conn, err := dialBounded(ctx, ep.Host, ep.Port)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	var buf []byte
	tmp := make([]byte, 1024)
	for len(buf) < fingerprintMaxBanner {
		n, rerr := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			// Search complete lines and a trailing line at EOF/read end.
			lines := strings.Split(string(buf), "\n")
			for i, raw := range lines {
				if i == len(lines)-1 && rerr == nil {
					continue // possibly partial line; wait for newline
				}
				line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
				if strings.HasPrefix(line, "SSH-2.0-") {
					sum := sha256.Sum256([]byte(line))
					return hex.EncodeToString(sum[:]), nil
				}
			}
			if rerr != nil {
				line := strings.TrimSpace(strings.TrimRight(lines[len(lines)-1], "\r"))
				if strings.HasPrefix(line, "SSH-2.0-") {
					sum := sha256.Sum256([]byte(line))
					return hex.EncodeToString(sum[:]), nil
				}
			}
		}
		if rerr != nil {
			if len(buf) == 0 {
				return "", rerr
			}
			break
		}
	}
	return "", errors.New("no SSH-2.0 identification line observed")
}

func readLineBounded(conn net.Conn, limit int) (string, error) {
	var buf []byte
	tmp := make([]byte, 256)
	for len(buf) < limit {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if idx := bytes.IndexByte(buf, '\n'); idx >= 0 {
				return string(buf[:idx+1]), nil
			}
		}
		if err != nil {
			if len(buf) == 0 {
				return "", err
			}
			return string(buf), nil
		}
	}
	return string(buf), nil
}

func observeSMTPBannerSHA256(ctx context.Context, ep domain.AssignedTargetEndpoint) (string, error) {
	conn, err := dialBounded(ctx, ep.Host, ep.Port)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	raw, err := readLineBounded(conn, fingerprintMaxBanner)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(strings.TrimRight(raw, "\r\n"))
	if !strings.HasPrefix(line, "220") || len(line) < 3 {
		return "", fmt.Errorf("smtp greeting did not start with 220")
	}
	sum := sha256.Sum256([]byte(line))
	return hex.EncodeToString(sum[:]), nil
}

func observeTCPBannerSHA256(ctx context.Context, ep domain.AssignedTargetEndpoint) (string, error) {
	conn, err := dialBounded(ctx, ep.Host, ep.Port)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	buf := make([]byte, fingerprintMaxBanner)
	n, err := conn.Read(buf)
	if n == 0 {
		if err != nil {
			return "", err
		}
		return "", errors.New("empty TCP banner")
	}
	normalized := strings.TrimSpace(strings.TrimRight(string(buf[:n]), "\r\n"))
	if normalized == "" {
		return "", errors.New("empty TCP banner")
	}
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:]), nil
}

const (
	smb2NegotiateDialect = 0x0210 // SMB 2.1
	smb2NegotiateSize    = 38     // request structure 36 + one dialect
)

func buildSMB2NegotiateRequest() []byte {
	// SMB2 header (64 bytes) + NEGOTIATE request (38 bytes).
	pdu := make([]byte, 0, 64+smb2NegotiateSize)
	// ProtocolId: 0xFE 'S' 'M' 'B'
	pdu = append(pdu, 0xFE, 'S', 'M', 'B')
	// StructureSize 64
	pdu = append(pdu, 64, 0)
	// CreditCharge 0
	pdu = append(pdu, 0, 0)
	// Status 0 (4)
	pdu = append(pdu, 0, 0, 0, 0)
	// Command NEGOTIATE 0 (2)
	pdu = append(pdu, 0, 0)
	// CreditRequest 1 (2)
	pdu = append(pdu, 1, 0)
	// Flags 0 (4)
	pdu = append(pdu, 0, 0, 0, 0)
	// NextCommand 0 (4)
	pdu = append(pdu, 0, 0, 0, 0)
	// MessageId 0 (8)
	pdu = append(pdu, make([]byte, 8)...)
	// Reserved 0 (4) + TreeId 0 (4) + SessionId 0 (8) + Signature 0 (16)
	pdu = append(pdu, make([]byte, 32)...)
	// NEGOTIATE request body.
	// StructureSize 36
	pdu = append(pdu, 36, 0)
	// DialectCount 1
	pdu = append(pdu, 1, 0)
	// SecurityMode 1 (signing enabled)
	pdu = append(pdu, 1, 0)
	// Reserved 0
	pdu = append(pdu, 0, 0)
	// Capabilities 0
	pdu = append(pdu, 0, 0, 0, 0)
	// ClientGuid 16 deterministic zeros
	pdu = append(pdu, make([]byte, 16)...)
	// ClientStartTime 0 (8)
	pdu = append(pdu, make([]byte, 8)...)
	// Dialects: SMB 2.1
	pdu = append(pdu, byte(smb2NegotiateDialect&0xff), byte((smb2NegotiateDialect>>8)&0xff))
	frame := make([]byte, 4+len(pdu))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(pdu)))
	copy(frame[4:], pdu)
	return frame
}

func observeSMBBannerSHA256(ctx context.Context, ep domain.AssignedTargetEndpoint) (string, error) {
	conn, err := dialBounded(ctx, ep.Host, ep.Port)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := conn.Write(buildSMB2NegotiateRequest()); err != nil {
		return "", err
	}
	var lenHeader [4]byte
	if _, err := io.ReadFull(conn, lenHeader[:]); err != nil {
		return "", err
	}
	frameLen := int(binary.BigEndian.Uint32(lenHeader[:]))
	if frameLen < 64 || frameLen > fingerprintMaxBanner {
		return "", fmt.Errorf("invalid SMB2 response frame length %d", frameLen)
	}
	resp := make([]byte, frameLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return "", err
	}
	if !bytes.Equal(resp[:4], []byte{0xFE, 'S', 'M', 'B'}) {
		return "", errors.New("response is not an SMB2 frame")
	}
	status := binary.LittleEndian.Uint32(resp[8:12])
	if len(resp) < 88 {
		return "", errors.New("SMB2 negotiate response is truncated")
	}
	structureSize := binary.LittleEndian.Uint16(resp[64:66])
	if structureSize != 65 {
		return "", fmt.Errorf("unexpected SMB2 negotiate structure size %d", structureSize)
	}
	securityMode := binary.LittleEndian.Uint16(resp[66:68])
	dialect := binary.LittleEndian.Uint16(resp[68:70])
	serverGUID := resp[72:88]
	canonical := fmt.Sprintf("smb2_negotiate_v1\nstatus=%08x\ndialect=%04x\nsecurity_mode=%04x\nserver_guid=%s",
		status, dialect, securityMode, hex.EncodeToString(serverGUID))
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:]), nil
}

func buildRDPConnectionRequest() []byte {
	// TPKT (4) + X.224 Connection Request (7) + RDP_NEG_REQ (8).
	pdu := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT v3, length 19
		0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP_NEG_REQ, TLS|RDP
	}
	return pdu
}

func observeRDPBannerSHA256(ctx context.Context, ep domain.AssignedTargetEndpoint) (string, error) {
	conn, err := dialBounded(ctx, ep.Host, ep.Port)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := conn.Write(buildRDPConnectionRequest()); err != nil {
		return "", err
	}
	var tpkt [4]byte
	if _, err := io.ReadFull(conn, tpkt[:]); err != nil {
		return "", err
	}
	if tpkt[0] != 0x03 {
		return "", errors.New("response is not a TPKT frame")
	}
	total := int(binary.BigEndian.Uint16(tpkt[2:4]))
	if total < 11 || total > fingerprintMaxBanner {
		return "", fmt.Errorf("invalid RDP TPKT length %d", total)
	}
	payload := make([]byte, total-4)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return "", err
	}
	if len(payload) < 7 || payload[1] != 0xD0 {
		return "", errors.New("response is not an X.224 Connection Confirm")
	}
	outcome := "none"
	selected := uint32(0)
	flags := byte(0)
	negType := byte(0)
	if len(payload) >= 15 {
		negType = payload[7]
		flags = payload[8]
		negLen := int(binary.LittleEndian.Uint16(payload[9:11]))
		if negLen != 8 {
			return "", fmt.Errorf("invalid RDP_NEG response length %d", negLen)
		}
		switch negType {
		case 0x02:
			outcome = "rsp"
			selected = binary.LittleEndian.Uint32(payload[11:15])
		case 0x03:
			outcome = "failure"
			selected = 0
		default:
			return "", fmt.Errorf("unknown RDP_NEG response type %02x", negType)
		}
	}
	canonical := fmt.Sprintf("rdp_x224_v1\noutcome=%s\nneg_type=%02x\nflags=%02x\nselected_protocol=%08x",
		outcome, negType, flags, selected)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:]), nil
}

// ObserveFingerprint performs a bounded, unauthenticated, protocol-appropriate
// fingerprint probe for the endpoint. It never supplies credentials and never
// touches U1 session/runtime metadata. Probe failure/timeout or an unobservable
// endpoint fails closed with ErrFingerprintUnavailable.
func (r *Resolver) ObserveFingerprint(ctx context.Context, ep domain.AssignedTargetEndpoint) (ObservedFingerprint, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !ep.FingerprintKind.Valid() {
		return ObservedFingerprint{}, fingerprintErr(fmt.Errorf("unsupported fingerprint kind %q", ep.FingerprintKind))
	}
	var hash string
	var err error
	switch ep.FingerprintKind {
	case domain.FingerprintTLSCertSHA256:
		hash, err = observeTLSCertSHA256(ctx, ep)
	case domain.FingerprintHTTPBannerSHA256:
		hash, err = observeHTTPBannerSHA256(ctx, ep)
	case domain.FingerprintSSHHostkeySHA256:
		hash, err = observeSSHHostkeySHA256(ctx, ep)
	case domain.FingerprintSSHBannerSHA256:
		hash, err = observeSSHBannerSHA256(ctx, ep)
	case domain.FingerprintProtocolBannerSHA256:
		switch ep.Protocol {
		case "smtp":
			hash, err = observeSMTPBannerSHA256(ctx, ep)
		case "smb":
			hash, err = observeSMBBannerSHA256(ctx, ep)
		case "rdp":
			hash, err = observeRDPBannerSHA256(ctx, ep)
		case "tcp":
			hash, err = observeTCPBannerSHA256(ctx, ep)
		default:
			err = fmt.Errorf("protocol_banner_sha256 is not supported for protocol %q", ep.Protocol)
		}
	default:
		err = fmt.Errorf("unsupported fingerprint kind %q", ep.FingerprintKind)
	}
	if err != nil {
		return ObservedFingerprint{}, fingerprintErr(err)
	}
	if hash == "" {
		return ObservedFingerprint{}, fingerprintErr(errors.New("empty fingerprint observation"))
	}
	return ObservedFingerprint{Kind: ep.FingerprintKind, SHA256: hash}, nil
}

// Pin compares the observed fingerprint kind and hash with the endpoint's
// pinned expected value. Kind mismatch or constant-time hash mismatch returns
// ErrTargetIdentityMismatch.
func (r *Resolver) Pin(_ context.Context, ep domain.AssignedTargetEndpoint, observed ObservedFingerprint) error {
	if observed.Kind != ep.FingerprintKind {
		return fmt.Errorf("%w: fingerprint kind %q does not match expected %q", ErrTargetIdentityMismatch, observed.Kind, ep.FingerprintKind)
	}
	if err := domain.CompareFingerprint(ep.ExpectedFingerprint, observed.SHA256); err != nil {
		return fmt.Errorf("%w: endpoint %q fingerprint mismatch", ErrTargetIdentityMismatch, ep.Ref)
	}
	return nil
}
