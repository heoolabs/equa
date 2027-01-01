package main

import (
	"bufio"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"fmt"
	"io"
	"log"
	"math"
	"nequa/internal/certgen"
	serve "nequa/internal/servemux"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bits-and-blooms/bloom/v3"
	"golang.org/x/crypto/chacha20poly1305"
)

type bloomFilter struct {
	mu       sync.Mutex
	active   *bloom.BloomFilter
	previous *bloom.BloomFilter
	count    uint
	limit    uint
}

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

var (
	globalBloom = createFilter(100_000, 1e-6)
	mirror      string
)

const configFileName = "config.json"

type furjeparams struct {
	Nonce  uint64
	Freq1  float64
	Freq2  float64
	Amp1   float64
	Amp2   float64
	Phase  float64
	Phase2 float64
	Seq    uint64
}

type Crypt struct {
	aead       cipher.AEAD
	key4enc    []byte
	key4client []byte
	key4server []byte
	sendSeq    uint64
	recvSeq    uint64
	furjeSeed  []byte
	fp         *furjeparams
}

type Transport struct {
	Conn          *net.Conn
	Send          uint64
	Traffic_limit float32
	Usage_limit   int
	Used          int
	Mu            sync.Mutex
	Crypt         *Crypt
}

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

const (
	headerSize = 8
	CLIENT     = false
	SERVER     = true
	SYN        = 0xA
	DATA       = 0xB
	CLOSE      = 0xC
	FAKE       = 0xF
	TCP        = 0x01
	UDP        = 0x09
)

type Stream struct {
	in   chan []byte
	done chan struct{}
}

var cfg Config
var err error

func main() {
	cfg, err = loadConfig()
	if err != nil {
		fmt.Printf("Error at parse json: %v", err)
		os.Exit(1)
	}
	cert, err := certgen.LoadOrCreate("server.crt", "server.key", cfg.ServerName)
	if err != nil {
		fmt.Println("cert error:", err)
		return
	}
	tlsConfig := &tls.Config{
		Certificates:  []tls.Certificate{cert.TLSCert},
		MinVersion:    tls.VersionTLS13,
		MaxVersion:    tls.VersionTLS13,
		Renegotiation: 0,
	}
	_, port, err := net.SplitHostPort(cfg.Server)
	if err != nil {
		return
	}
	listener, err := net.Listen("tcp", ":"+port)
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Printf("Error accepting connection: %v\n", err)
			continue
		}
		log.Printf("ok ip=%s", conn.RemoteAddr())
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.SetNoDelay(true)
		}
		go handleMuxClient(conn, tlsConfig)
	}
}

func fallback(clientConn net.Conn) {
	defer clientConn.Close()
	host, port, err := net.SplitHostPort(cfg.ServerName)
	if err != nil {
		host = cfg.ServerName
		port = "443"
	}
	serverAddr := net.JoinHostPort(host, port)
	targetConn, err := net.DialTimeout("tcp", serverAddr, 10*time.Second)
	if err != nil {
		fmt.Printf("Dial error: %v\n", err)
		return
	}
	defer targetConn.Close()
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(targetConn, clientConn)
		if tcpConn, ok := targetConn.(*net.TCPConn); ok {
			tcpConn.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		io.Copy(clientConn, targetConn)
		if tcpConn, ok := clientConn.(*net.TCPConn); ok {
			tcpConn.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (c *peekConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func createFilter(limit uint, fpRate float64) *bloomFilter {
	return &bloomFilter{
		active:   bloom.NewWithEstimates(limit, fpRate),
		previous: bloom.NewWithEstimates(limit, fpRate),
		limit:    limit,
	}
}

func (b *bloomFilter) filter(data []byte) bool {
	piece := data[:8]
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active.Test(piece) || b.previous.Test(piece) {
		return true
	}
	if b.count >= b.limit {
		b.previous.ClearAll()
		b.active, b.previous = b.previous, b.active
		b.count = 0
	}
	b.active.Add(piece)
	b.count++
	return false
}

func bloomCheck(data []byte) bool {
	if len(data) < 8 {
		return true
	}
	return globalBloom.filter(data)
}

func loadConfig() (Config, error) {
	data, err := os.ReadFile(configFileName)
	if err != nil {
		return Config{}, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func decodeFurje(raw string) (*FurjeConfig, error) {
	parts := strings.Split(raw, ",")
	if len(parts) != 8 {
		return nil, fmt.Errorf("invalid pp parameter: expected 8 comma-separated values")
	}
	var vals [6]float64
	for i := 0; i < 6; i++ {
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

func handleMuxClient(rConn net.Conn, tlsConfig *tls.Config) {
	defer rConn.Close()
	pConn := &peekConn{
		Conn: rConn,
		r:    bufio.NewReader(rConn),
	}
	_ = rConn.SetReadDeadline(time.Now().Add(33 * time.Second))
	header, err := pConn.r.Peek(43)
	_ = rConn.SetReadDeadline(time.Time{})
	if err != nil {
		log.Printf("fallback reason=peek ip=%s err=%v", rConn.RemoteAddr(), err)
		fallback(pConn)
		return
	}
	if header[0] != 0x16 || header[5] != 0x01 {
		log.Printf("fallback reason=notTLS ip=%s", rConn.RemoteAddr())
		fallback(pConn)
		return
	}
	clientRandom := header[11:43]
	clientMac := clientRandom[16:32]
	var psk [][]byte
	cKey, err := base64.RawURLEncoding.DecodeString(cfg.PreSharedKey)
	if err != nil {
		return
	}
	psk = append(psk, cKey)
	key := validKey(psk, clientRandom[0:16], clientMac)
	if key == nil {
		log.Printf("fallback reason=bad mac ip=%s", rConn.RemoteAddr())
		fallback(pConn)
		return
	}
	if bloomCheck(clientMac[:8]) {
		log.Printf("fallback reason=replay bloom ip=%s", rConn.RemoteAddr())
		fallback(pConn)
		return
	}
	tlsConn := tls.Server(pConn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()
	state := tlsConn.ConnectionState()
	keyMat, err := state.ExportKeyingMaterial(cfg.Label, key, 112)
	if err != nil {
		fmt.Printf("Error at export keying material: %v", err)
		return
	}
	sC := serve.Config{
		Server:        cfg.Server,
		Label:         cfg.Label,
		ServerName:    cfg.ServerName,
		PreSharedKey:  cfg.PreSharedKey,
		Fingerprint:   cfg.Fingerprint,
		PaddingParams: (*serve.FurjeConfig)(cfg.PaddingParams),
	}
	serve.ServeSession(tlsConn, keyMat, &sC)
}

func validKey(keys [][]byte, packet []byte, receivedMac []byte) []byte {
	for _, key := range keys {
		expMac := calcMac(key, packet)
		if subtle.ConstantTimeCompare(expMac, receivedMac) == 1 {
			return key
		}
	}
	return nil
}

func calcMac(key, packet []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(packet)
	return mac.Sum(nil)[:16]
}

func furjefrag(bytes [32]byte) *furjeparams {
	rawNonce := binary.BigEndian.Uint64(bytes[:8])
	rawFreq := binary.BigEndian.Uint64(bytes[8:16])
	rawPhase := binary.BigEndian.Uint64(bytes[16:24])
	rawAmp := binary.BigEndian.Uint64(bytes[24:32])
	angleFromSeed := (float64(rawAmp&0xFFFF) / 65536.0) * 2 * math.Pi
	phase := (float64(rawPhase&0xFFFF) / 65536.0) * 2 * math.Pi
	phase2 := (float64(rawPhase>>16&0xFFFF) / 65536.0) * 2 * math.Pi
	s := math.Sin(angleFromSeed)
	fs := math.Sin(float64(rawFreq&0xFFFF)/65536.0) * (2 * math.Pi)
	fc := math.Cos(float64(rawFreq>>16&0xFFFF)/65536.0) * (2 * math.Pi)
	w := cfg.PaddingParams.W1 + cfg.PaddingParams.W2*(s*s)
	fp := &furjeparams{
		Nonce:  rawNonce&0xFFFFF | 1,
		Freq1:  cfg.PaddingParams.Freq1Min + cfg.PaddingParams.Freq1Max*fs,
		Freq2:  cfg.PaddingParams.Freq1Max + cfg.PaddingParams.Freq2Max*fc,
		Amp1:   w,
		Amp2:   1.0 - w,
		Phase:  phase,
		Phase2: phase2,
	}
	for attempts := 0; attempts < 5; attempts++ {
		var mask = make([]uint64, (cfg.PaddingParams.MaxLen-cfg.PaddingParams.MinLen)+1)
		unique := 0
		for step := uint64(0); step < 20; step++ {
			idx := fp.chunkSize(step) - int(cfg.PaddingParams.MinLen)
			if mask[idx>>6]&(1<<(idx&63)) == 0 {
				mask[idx>>6] |= 1 << (idx & 63)
				unique++
			}
		}
		if unique >= 12 {
			break
		}
		fp.Nonce += 2
	}
	return fp
}

func (fp *furjeparams) chunkSize(step uint64) int {
	t := float64(fp.Nonce*step) / math.Pi
	wave := fp.Amp1*math.Sin(t*fp.Freq1+fp.Phase) + fp.Amp2*math.Cos(t*fp.Freq2+fp.Phase2)
	normalized := (wave + 1.0) / 2.0
	return int(math.Round(float64(cfg.PaddingParams.MinLen) + normalized*float64(cfg.PaddingParams.MaxLen)))
}

func makeNonce(base []byte, seq uint64) [24]byte {
	var nonce [24]byte
	copy(nonce[:], base)
	op := binary.BigEndian.Uint64(nonce[16:24])
	binary.BigEndian.PutUint64(nonce[16:24], op^seq)
	return nonce
}

func crypto(key4enc, key4client, key4server []byte, furjeSeed []byte) (*Crypt, error) {
	aead, err := chacha20poly1305.NewX(key4enc)
	if err != nil {
		return nil, err
	}
	var seedArr [32]byte
	copy(seedArr[:], furjeSeed)
	return &Crypt{
		aead:       aead,
		key4client: key4client,
		key4server: key4server,
		fp:         furjefrag(seedArr),
	}, nil
}
