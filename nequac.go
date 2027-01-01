package main

import (
	"crypto/cipher"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	mrand "math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/chacha20poly1305"
)

/*
[0:1]  - packet length
[2]    - command
[3]    - typeTransport
[4:8]  - streamID
[9:10] - address length

	FINISH:
	|furjefrag for padding
	|
*/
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
	Mu     sync.Mutex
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
    pooplSize = 4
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
	in    chan []byte
	done  chan struct{}
	crypt *Crypt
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
	Conn          *utls.UConn
	Streams       map[uint32]*Stream
	Send          uint64
	Traffic_limit float32
	Usage_limit   int
	Used          int
	Appx          int
	Mu            sync.Mutex
	Crypt         *Crypt
}

var cfg Config
var err error

func main() {
	cfg, err = loadConfig()
	if err != nil {
		fmt.Printf("Error at parse json: %v", err)
		os.Exit(1)
	}
	pool, err := initPool()
	if err != nil {
		fmt.Println("error at init pool:", err)
		return
	}
	var poolMu sync.Mutex
	socksListener, err := net.Listen("tcp", cfg.SocksServer)
	if err != nil {
		fmt.Printf("error at listen %v:%v\n", err, cfg.SocksServer)
		os.Exit(1)
	}
	for {
		sConn, err := socksListener.Accept()
		if err != nil {
			continue
		}
		poolMu.Lock()
		tr, _ := pickTransport(pool)
		if tr == nil {
			newTr, err := createNewTransport()
			if err != nil {
				poolMu.Unlock()
				sConn.Close()
				continue
			}
			go newTr.readLoop()
			pool[0] = newTr
			tr = newTr
		}
		tr.Mu.Lock()
		tr.Usage_limit--
		tr.Mu.Unlock()
		poolMu.Unlock()
		go transport(sConn, tr)
	}
}

func parseSocks(cConn net.Conn) (string, byte, *net.UDPConn, error) {
	var current_transport byte = 0
	var buf [257]byte
	if _, err := io.ReadFull(cConn, buf[:2]); err != nil {
		return "", 0, nil, err
	}
	if buf[0] != 0x05 {
		return "", 0, nil, errors.New("not socks")
	}
	if _, err := io.ReadFull(cConn, buf[:buf[1]]); err != nil {
		return "", 0, nil, err
	}
	if _, err := cConn.Write([]byte{0x05, 0x00}); err != nil {
		return "", 0, nil, err
	}
	if _, err := io.ReadFull(cConn, buf[:4]); err != nil {
		return "", 0, nil, err
	}
	if buf[1] == 0x01 {
		current_transport = TCP
	} else if buf[1] == 0x03 {
		current_transport = UDP
	} else {
		fmt.Printf("Unsupported socks command: %v\n", buf[1])
		cConn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", 0, nil, errors.New("unsupported socks command")
	}
	var host string
	switch buf[3] {
	case 0x01:
		if _, err := io.ReadFull(cConn, buf[:4]); err != nil {
			return "", 0, nil, err
		}
		host = net.IP(buf[:4]).String()
	case 0x03:
		if _, err := io.ReadFull(cConn, buf[:1]); err != nil {
			return "", 0, nil, err
		}
		dLen := buf[0]
		if _, err := io.ReadFull(cConn, buf[:dLen]); err != nil {
			return "", 0, nil, err
		}
		host = string(buf[:dLen])
	case 0x04:
		if _, err := io.ReadFull(cConn, buf[:16]); err != nil {
			return "", 0, nil, err
		}
		host = net.IP(buf[:16]).String()
	default:
		return "", 0, nil, errors.New("invalid socks")
	}

	if _, err := io.ReadFull(cConn, buf[:2]); err != nil {
		return "", 0, nil, err
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(buf[:2])))
	if current_transport == TCP {
		if _, err := cConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return "", 0, nil, err
		}
		return net.JoinHostPort(host, port), current_transport, nil, nil
	}
	localTCPAddr := cConn.LocalAddr().(*net.TCPAddr)
	udpAddr := &net.UDPAddr{IP: localTCPAddr.IP, Port: 0}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return "", 0, nil, err
	}
	boundAddr := udpConn.LocalAddr().(*net.UDPAddr)
	reply := []byte{0x05, 0x00, 0x00}
	if ipv4 := boundAddr.IP.To4(); ipv4 != nil {
		reply = append(reply, 0x01)
		reply = append(reply, ipv4...)
	} else {
		reply = append(reply, 0x04)
		reply = append(reply, boundAddr.IP.To16()...)
	}
	portB := make([]byte, 2)
	binary.BigEndian.PutUint16(portB, uint16(boundAddr.Port))
	reply = append(reply, portB...)
	if _, err := cConn.Write(reply); err != nil {
		udpConn.Close()
		return "", 0, nil, err
	}
	return net.JoinHostPort(host, port), UDP, udpConn, nil
}

func randFloat(min, max float32) float32 {
	return min + rand.Float32()*(max-min)
}

func framing(buf []byte, n int, typeTransport, command byte, id uint32) []byte {
	binary.BigEndian.PutUint16(buf[0:2], uint16(n))
	buf[2] = command
	buf[3] = typeTransport
	binary.BigEndian.PutUint32(buf[4:8], id)
	return buf[:headerSize+n]
}

func openConn(addr string) (*utls.UConn, *Crypt, error) {
	utlsConfig := &utls.Config{
		ServerName:         cfg.ServerName,
		MinVersion:         utls.VersionTLS13,
		MaxVersion:         utls.VersionTLS13,
		InsecureSkipVerify: true,
		Renegotiation:      0,
	}
	conn, err := net.DialTimeout("tcp", cfg.Server, 8*time.Second)
	if err != nil {
		fmt.Printf("Error at tls dial: %v", err)
		return nil, nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	uConn := utls.UClient(conn, utlsConfig, *recv_fprint(cfg.Fingerprint))
	if err := uConn.BuildHandshakeState(); err != nil {
		fmt.Printf("Error at build handshake: %v", err)
		uConn.Close()
		return nil, nil, err
	}
	var random = make([]byte, 32)
	copy(random, uConn.HandshakeState.Hello.Random)
	psk, err := base64.RawURLEncoding.DecodeString(cfg.PreSharedKey)
	if err != nil {
		uConn.Close()
		return nil, nil, err
	}
	mac := calcMac(psk, random[:16])
	copy(random[16:32], mac)
	copy(uConn.HandshakeState.Hello.Random, random)
	if err := uConn.Handshake(); err != nil {
		fmt.Printf("Error at handshake: %v", err)
		uConn.Close()
		return nil, nil, err
	}
	utlsConfig.Renegotiation = utls.RenegotiateNever
	state := uConn.ConnectionState()
	keyMat, err := state.ExportKeyingMaterial(cfg.Label, psk, 112)
	if err != nil {
		fmt.Printf("Error at export keying material: %v\n", err)
		uConn.Close()
		return nil, nil, err
	}
	crypt, err := crypto(keyMat[:32], keyMat[32:56], keyMat[56:80], keyMat[80:112])
	if err != nil {
		fmt.Println("Error at crypto:", err)
		return nil, nil, err
	}
	return uConn, crypt, nil
}

func (t *Transport) send(command byte, id uint32, data []byte, typeTransport byte, isServer bool) error {
	t.Mu.Lock()
	defer t.Mu.Unlock()
	for {
		var bodySize int
		t.Crypt.fp.Mu.Lock()
		if t.Crypt.fp.Seq >= 20 {
			bodySize = 4096
		} else {
			bodySize = t.Crypt.fp.chunkSize(t.Crypt.fp.Seq)
			t.Crypt.fp.Seq++
		}
		t.Crypt.fp.Mu.Unlock()
		maxPayload := bodySize - headerSize
		if maxPayload < 0 {
			maxPayload = 0
		}
		chunk := data
		if len(chunk) > maxPayload {
			chunk = data[:maxPayload]
			data = data[maxPayload:]
		} else {
			data = nil
		}
		overhead := 0
		if t.Crypt != nil {
			overhead = t.Crypt.aead.Overhead()
		}
		buf := make([]byte, bodySize+overhead)
		buf[0] = command
		buf[1] = typeTransport
		binary.BigEndian.PutUint32(buf[2:6], id)
		binary.BigEndian.PutUint16(buf[6:8], uint16(len(chunk)))
		copy(buf[8:8+len(chunk)], chunk)
		if t.Crypt != nil {
			var base []byte
			if isServer {
				base = t.Crypt.key4server
			} else {
				base = t.Crypt.key4client
			}
			nonce := makeNonce(base, t.Crypt.sendSeq)
			t.Crypt.sendSeq++
			plaintext := buf[:bodySize]
			t.Crypt.aead.Seal(plaintext[:0], nonce[:], plaintext, nil)
		}
		if _, err := t.Conn.Write(buf); err != nil {
			return err
		}
		t.Send += uint64(len(buf))
		if len(data) == 0 {
			return nil
		}
	}
}

func (t *Transport) readLoop() {
	defer func() {
		t.Conn.Close()
		t.Mu.Lock()
		defer t.Mu.Unlock()
		for id, st := range t.Streams {
			close(st.in)
			delete(t.Streams, id)
		}
	}()
	for {
		var bodySize int
		if t.Crypt.recvSeq >= 20 {
			bodySize = 4096
		} else {
			bodySize = t.Crypt.fp.chunkSize(t.Crypt.recvSeq)
		}
		frameLen := bodySize + t.Crypt.aead.Overhead()
		inner := make([]byte, frameLen)
		if _, err := io.ReadFull(t.Conn, inner); err != nil {
			return
		}
		nonce := makeNonce(t.Crypt.key4server, t.Crypt.recvSeq)
		t.Crypt.recvSeq++
		plaintext, err := t.Crypt.aead.Open(inner[:0], nonce[:], inner, nil)
		if err != nil {
			fmt.Println("client decrypt err:", err)
			return
		}
		command := plaintext[0]
		id := binary.BigEndian.Uint32(plaintext[2:6])
		dataLen := int(binary.BigEndian.Uint16(plaintext[6:8]))

		if headerSize+dataLen > len(plaintext) {
			return
		}
		data := make([]byte, dataLen)
		copy(data, plaintext[8:8+dataLen])

		t.Mu.Lock()
		st := t.Streams[id]
		if st != nil && command == CLOSE {
			delete(t.Streams, id)
		}
		t.Mu.Unlock()

		if st == nil {
			continue
		}
		switch command {
		case DATA:
			select {
			case st.in <- data:
			case <-st.done:
			}
		case CLOSE:
			close(st.in)
		}
	}
}

func createNewTransport() (*Transport, error) {
	utlsConn, crypt, err := openConn(cfg.Server)
	if err != nil {
		fmt.Println(err)
		return nil, err
	}
	t := &Transport{
		Conn:          utlsConn,
		Traffic_limit: randFloat(31.3, 173.9),
		Usage_limit:   mrand.IntN(16) + 13,
		Used:          0,
		Appx:          20,
		Streams:       make(map[uint32]*Stream),
		Crypt:         crypt,
	}
	return t, nil
}

func initPool() ([]*Transport, error) {
	pool := make([]*Transport, 0, poopSize)
	for i := 0; i < poopSize; i++ {
		tr, err := createNewTransport()
		if err != nil {
			return nil, err
		}
		pool = append(pool, tr)
		go tr.readLoop()
	}
	return pool, nil
}

func transport(sConn net.Conn, tr *Transport) {
	defer sConn.Close()
	addr, typeTransport, udpConn, err := parseSocks(sConn)
	if err != nil {
		fmt.Println("error at parse socks:", err)
		return
	}
	if typeTransport != TCP {
		defer udpConn.Close()
	}
	st := &Stream{
		in:   make(chan []byte, 64),
		done: make(chan struct{}),
	}
	tr.Mu.Lock()
	var streamID uint32
	for {
		streamID = mrand.Uint32()
		if _, exists := tr.Streams[streamID]; !exists && streamID != 0 {
			tr.Streams[streamID] = st
			break
		}
	}
	tr.Mu.Unlock()
	defer func() {
		close(st.done)
		tr.Mu.Lock()
		delete(tr.Streams, streamID)
		tr.Mu.Unlock()
		tr.send(CLOSE, streamID, nil, typeTransport, CLIENT)
	}()
	switch typeTransport {
	case TCP:
		if err := tr.send(SYN, streamID, []byte(addr), typeTransport, CLIENT); err != nil {
			return
		}
		for c := mrand.IntN(3) + 1; c > 0; c-- {
			if err := tr.sendFake(streamID, TCP); err != nil {
				return
			}
		}
		go func() {
			defer sConn.Close()
			for {
				select {
				case data, ok := <-st.in:
					if !ok {
						return
					}
					if _, err := sConn.Write(data); err != nil {
						return
					}
				case <-st.done:
					return
				}
			}
		}()
		buf := make([]byte, 16*1024)
		for {
			n, err := sConn.Read(buf)
			if n > 0 {
				if sendErr := tr.send(DATA, streamID, buf[:n], typeTransport, CLIENT); sendErr != nil {
					return
				}
				tr.Mu.Lock()
				tr.Traffic_limit -= float32(n) / (1024 * 1024)
				tr.Usage_limit--
				tr.Used++
				tr.Mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	case UDP:
		go func() {
			io.Copy(io.Discard, sConn)
			udpConn.Close()
		}()
		var clientAddr *net.UDPAddr
		var socksHeader []byte
		synSent := false
		go func() {
			defer udpConn.Close()
			for {
				select {
				case data, ok := <-st.in:
					if !ok {
						return
					}
					if clientAddr != nil && len(socksHeader) > 0 {
						resp := make([]byte, len(socksHeader)+len(data))
						copy(resp, socksHeader)
						copy(resp[len(socksHeader):], data)
						if _, err := udpConn.WriteToUDP(resp, clientAddr); err != nil {
							return
						}
					}
				case <-st.done:
					return
				}
			}
		}()
		buf := make([]byte, 65535)
		for {
			n, clAddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			dstAddr, header, payload, err := parseSocksUDP(buf[:n])
			if err != nil {
				return
			}
			if !synSent {
				socksHeader = header
				clientAddr = clAddr
				if sendErr := tr.send(SYN, streamID, []byte(dstAddr), UDP, CLIENT); sendErr != nil {
					return
				}
				for c := mrand.IntN(3) + 1; c > 0; c-- {
					if err := tr.sendFake(streamID, UDP); err != nil {
						return
					}
				}
				synSent = true
			}
			if sendErr := tr.send(DATA, streamID, payload, UDP, CLIENT); sendErr != nil {
				return
			}
			tr.Mu.Lock()
			tr.Traffic_limit -= float32(len(payload)) / (1024 * 1024)
			tr.Mu.Unlock()
			// in the future add flow control for UDP
		}
	}
}

func parseSocksUDP(packet []byte) (string, []byte, []byte, error) {
	if len(packet) < 10 || packet[2] != 0x00 {
		return "", nil, nil, errors.New("invalid udp packet")
	}
	var host string
	var offset int
	switch packet[3] {
	case 0x01:
		if len(packet) < 10 {
			return "", nil, nil, errors.New("invalid ipv4")
		}
		host = net.IP(packet[4:8]).String()
		offset = 8
	case 0x03:
		dLen := int(packet[4])
		if len(packet) < 7+dLen {
			return "", nil, nil, errors.New("short domain")
		}
		host = string(packet[5 : 5+dLen])
		offset = 5 + dLen
	case 0x04:
		if len(packet) < 22 {
			return "", nil, nil, errors.New("invalid ipv6")
		}
		host = net.IP(packet[4:20]).String()
		offset = 20
	default:
		return "", nil, nil, errors.New("unsupported/unknown type")
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(packet[offset : offset+2])))
	headerEnd := offset + 2
	headerCopy := append([]byte(nil), packet[:headerEnd]...)
	return net.JoinHostPort(host, port), headerCopy, packet[headerEnd:], nil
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

func recv_fprint(f string) *utls.ClientHelloID {
	switch f {
	case "chrome":
		return &utls.HelloChrome_Auto
	case "edge":
		return &utls.HelloEdge_Auto
	case "firefox":
		return &utls.HelloFirefox_Auto
	case "ios":
		return &utls.HelloIOS_Auto
	case "360":
		return &utls.Hello360_Auto
	case "randomized":
		return &utls.HelloRandomized
	}
	return &utls.HelloFirefox_Auto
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

func (tr *Transport) sendFake(streamID uint32, proto byte) error {
	time.Sleep(time.Duration(mrand.IntN(3)+1) * time.Millisecond)
	fakeLen := mrand.IntN(256) + 64
	fakePayload := make([]byte, fakeLen)
	_, _ = crand.Read(fakePayload)
	if err := tr.send(FAKE, streamID, fakePayload, proto, CLIENT); err != nil {
		return err
	}
	time.Sleep(time.Duration(mrand.IntN(3)+1) * time.Millisecond)
	return nil
}

func pickTransport(pool []*Transport) (*Transport, int) {
	var best *Transport
	bestIdx := -1
	minScore := math.MaxInt
	for i, tr := range pool {
		tr.Mu.Lock()
		if tr.Usage_limit <= 0 || tr.Traffic_limit <= 0 {
			tr.Mu.Unlock()
			continue
		}
		score := len(tr.Streams)
		tr.Mu.Unlock()

		if score < minScore {
			minScore = score
			best = tr
			bestIdx = i
		}
	}
	return best, bestIdx
}
