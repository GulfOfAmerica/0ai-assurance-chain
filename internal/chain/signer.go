package chain

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// SignerBackendLocal identifies an in-process Ed25519 KeyPair signer.
	SignerBackendLocal = "local"
	// SignerBackendExternalUnix identifies an isolated external signer daemon over a Unix domain socket.
	SignerBackendExternalUnix = "external-unix"

	defaultSignerTimeout = 5 * time.Second
	maxSignerLineBytes   = 1 << 20 // 1 MiB
)

// ConsensusSigner abstracts consensus signing (block headers, BFT precommits, snapshots, checkpoints)
// so validators can run with either an in-process key or an isolated external HSM/KMS signer daemon.
type ConsensusSigner interface {
	Address() string
	PubKeyHex() string
	Sign(msg []byte) ([]byte, error)
	Backend() string
}

// LocalSigner implements ConsensusSigner using an in-memory Ed25519 KeyPair.
type LocalSigner struct {
	kp KeyPair
}

// NewLocalSigner wraps kp as a ConsensusSigner.
func NewLocalSigner(kp KeyPair) *LocalSigner {
	return &LocalSigner{kp: kp}
}

func (s *LocalSigner) Address() string   { return s.kp.Address }
func (s *LocalSigner) PubKeyHex() string { return s.kp.PubKeyHex() }
func (s *LocalSigner) Backend() string   { return SignerBackendLocal }

func (s *LocalSigner) Sign(msg []byte) ([]byte, error) {
	if len(s.kp.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("local signer missing valid Ed25519 private key")
	}
	return ed25519.Sign(s.kp.PrivateKey, msg), nil
}

// SignHexWithSigner signs msg and returns the lowercase hex-encoded 64-byte Ed25519 signature.
func SignHexWithSigner(signer ConsensusSigner, msg []byte) (string, error) {
	if signer == nil {
		return "", errors.New("consensus signer is required")
	}
	sig, err := signer.Sign(msg)
	if err != nil {
		return "", err
	}
	if len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("signer returned invalid signature length %d (expected %d)", len(sig), ed25519.SignatureSize)
	}
	return hex.EncodeToString(sig), nil
}

type signerRPCRequest struct {
	Method     string `json:"method"`
	PayloadHex string `json:"payload_hex,omitempty"`
}

type signerRPCResponse struct {
	Address      string `json:"address,omitempty"`
	PubKey       string `json:"pub_key,omitempty"`
	Backend      string `json:"backend,omitempty"`
	SignatureHex string `json:"signature_hex,omitempty"`
	Error        string `json:"error,omitempty"`
}

// SocketSigner implements ConsensusSigner by calling an isolated external signer daemon over a Unix domain socket.
type SocketSigner struct {
	socketPath string
	timeout    time.Duration
	address    string
	pubKeyHex  string
	pubKey     ed25519.PublicKey
	backend    string
}

// NewSocketSigner connects to socketPath, fetches and validates the signer's public key, and returns a SocketSigner.
func NewSocketSigner(socketPath string) (*SocketSigner, error) {
	return NewSocketSignerWithTimeout(socketPath, defaultSignerTimeout)
}

// NewSocketSignerWithTimeout connects to socketPath with an explicit per-RPC timeout.
func NewSocketSignerWithTimeout(socketPath string, timeout time.Duration) (*SocketSigner, error) {
	clean := strings.TrimSpace(socketPath)
	if clean == "" {
		return nil, errors.New("signer socket path is required")
	}
	if timeout <= 0 {
		timeout = defaultSignerTimeout
	}
	s := &SocketSigner{
		socketPath: clean,
		timeout:    timeout,
		backend:    SignerBackendExternalUnix,
	}
	resp, err := s.call(signerRPCRequest{Method: "pubkey"})
	if err != nil {
		return nil, fmt.Errorf("query external signer pubkey at %s: %w", clean, err)
	}
	pub, err := ParsePubKeyHex(resp.PubKey)
	if err != nil {
		return nil, fmt.Errorf("external signer returned invalid pub_key: %w", err)
	}
	addr := strings.TrimSpace(resp.Address)
	if addr == "" {
		addr = AddressFromPubKey(pub)
	}
	if err := ValidateAddress(addr); err != nil {
		return nil, fmt.Errorf("external signer returned invalid address: %w", err)
	}
	s.address = addr
	s.pubKeyHex = strings.ToLower(strings.TrimSpace(resp.PubKey))
	s.pubKey = pub
	if strings.TrimSpace(resp.Backend) != "" {
		s.backend = strings.TrimSpace(resp.Backend)
	}
	return s, nil
}

func (s *SocketSigner) Address() string   { return s.address }
func (s *SocketSigner) PubKeyHex() string { return s.pubKeyHex }
func (s *SocketSigner) Backend() string   { return s.backend }

func (s *SocketSigner) Sign(msg []byte) ([]byte, error) {
	resp, err := s.call(signerRPCRequest{
		Method:     "sign",
		PayloadHex: hex.EncodeToString(msg),
	})
	if err != nil {
		return nil, err
	}
	sig, err := hex.DecodeString(strings.TrimSpace(resp.SignatureHex))
	if err != nil {
		return nil, fmt.Errorf("external signer returned invalid signature_hex: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("external signer returned signature length %d (expected %d)", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(s.pubKey, msg, sig) {
		return nil, errors.New("external signer returned signature that failed local Ed25519 verification")
	}
	return sig, nil
}

func (s *SocketSigner) call(req signerRPCRequest) (signerRPCResponse, error) {
	conn, err := net.DialTimeout("unix", s.socketPath, s.timeout)
	if err != nil {
		return signerRPCResponse{}, err
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(s.timeout)); err != nil {
		return signerRPCResponse{}, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return signerRPCResponse{}, err
	}
	raw = append(raw, '\n')
	if _, err := conn.Write(raw); err != nil {
		return signerRPCResponse{}, fmt.Errorf("write signer request: %w", err)
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 4096), maxSignerLineBytes)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return signerRPCResponse{}, fmt.Errorf("read signer response: %w", err)
		}
		return signerRPCResponse{}, errors.New("external signer closed connection without response")
	}
	var resp signerRPCResponse
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return signerRPCResponse{}, fmt.Errorf("decode signer response: %w", err)
	}
	if strings.TrimSpace(resp.Error) != "" {
		return signerRPCResponse{}, errors.New(strings.TrimSpace(resp.Error))
	}
	return resp, nil
}

// SignerServer exposes a ConsensusSigner over a local Unix domain socket (0600) using newline-delimited JSON RPC.
type SignerServer struct {
	socketPath string
	signer     ConsensusSigner
	timeout    time.Duration

	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

// NewSignerServer constructs a SignerServer bound to socketPath backed by signer.
func NewSignerServer(socketPath string, signer ConsensusSigner) (*SignerServer, error) {
	clean := strings.TrimSpace(socketPath)
	if clean == "" {
		return nil, errors.New("signer socket path is required")
	}
	if signer == nil {
		return nil, errors.New("consensus signer is required")
	}
	return &SignerServer{
		socketPath: clean,
		signer:     signer,
		timeout:    defaultSignerTimeout,
	}, nil
}

// Serve binds the Unix domain socket with 0600 permissions and serves pubkey/sign requests until ctx is canceled.
// If onReady is non-nil, it is called once the socket is listening and chmodded.
func (s *SignerServer) Serve(ctx context.Context, onReady func(socketPath string)) error {
	dir := filepath.Dir(s.socketPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create signer socket directory: %w", err)
		}
	}
	if info, err := os.Stat(s.socketPath); err == nil {
		if info.IsDir() {
			return fmt.Errorf("signer socket path %s is a directory", s.socketPath)
		}
		if err := os.Remove(s.socketPath); err != nil {
			return fmt.Errorf("remove stale signer socket %s: %w", s.socketPath, err)
		}
	}

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", s.socketPath, err)
	}
	if err := os.Chmod(s.socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
		return fmt.Errorf("chmod signer socket %s: %w", s.socketPath, err)
	}

	s.mu.Lock()
	s.listener = ln
	s.closed = false
	s.mu.Unlock()

	defer func() {
		_ = s.Close()
	}()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	if onReady != nil {
		onReady(s.socketPath)
	}

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			wasClosed := s.closed
			s.mu.Unlock()
			if wasClosed || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				wg.Wait()
				return nil
			}
			wg.Wait()
			return fmt.Errorf("accept signer connection: %w", err)
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

// Close shuts down the listener and removes the Unix socket file.
func (s *SignerServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.listener
	s.listener = nil
	s.mu.Unlock()

	var firstErr error
	if ln != nil {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			firstErr = err
		}
	}
	if err := os.Remove(s.socketPath); err != nil && !os.IsNotExist(err) && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func (s *SignerServer) handleConn(conn net.Conn) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 4096), maxSignerLineBytes)

	for {
		_ = conn.SetDeadline(time.Now().Add(s.timeout))
		if !scanner.Scan() {
			return
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		resp := s.handleRequest([]byte(line))
		raw, err := json.Marshal(resp)
		if err != nil {
			return
		}
		raw = append(raw, '\n')
		if _, err := conn.Write(raw); err != nil {
			return
		}
	}
}

func (s *SignerServer) handleRequest(raw []byte) signerRPCResponse {
	var req signerRPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return signerRPCResponse{Error: fmt.Sprintf("invalid json request: %v", err)}
	}
	switch strings.ToLower(strings.TrimSpace(req.Method)) {
	case "pubkey":
		return signerRPCResponse{
			Address: s.signer.Address(),
			PubKey:  s.signer.PubKeyHex(),
			Backend: SignerBackendExternalUnix,
		}
	case "sign":
		payload, err := hex.DecodeString(strings.TrimSpace(req.PayloadHex))
		if err != nil {
			return signerRPCResponse{Error: fmt.Sprintf("invalid payload_hex: %v", err)}
		}
		sig, err := s.signer.Sign(payload)
		if err != nil {
			return signerRPCResponse{Error: fmt.Sprintf("sign failed: %v", err)}
		}
		return signerRPCResponse{
			SignatureHex: hex.EncodeToString(sig),
		}
	default:
		return signerRPCResponse{Error: fmt.Sprintf("unsupported signer method %q", req.Method)}
	}
}
