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
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bits-and-blooms/bloom/v3"
	"golang.org/x/crypto/chacha20poly1305"
)

var (
	globalBloom         = createFilter(100_000, 1e-6)
	fr11, fr12  float64 = 0.3, 1.24
	fr21, fr22  float64 = 1.25, 2.30
	w1, w2      float64 = 0.35, 0.30
	ml1, ml2    float64 = 47, 1153
	servhost    string
	mirror      string
)

type tunnel struct {
	aead       cipher.AEAD
	key4client []byte
	key4server []byte
	sConn      net.Conn
	sendSeq    uint64
	recvSeq    uint64
	fp         *furjeparams
}
type furjeparams struct {
	Nonce   uint64
	Freq1   float64
	Freq2   float64
	Amp1    float64
	Amp2    float64
	Phase   float64
	Phase2  float64
	SendSeq uint64
}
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

const (
	label string = "equa-v1"
)

func main() {
	flag.StringVar(&servhost, "svhost", "0.0.0.0:443", "listen addr, basically 0.0.0.0")
	flag.StringVar(&mirror, "mr", "127.0.0.1", "mirror ip/domain")
	flag.Parse()
	psk := loadkeys()
	cert, err := tls.LoadX509KeyPair("server.crt", "server.key")
	if err != nil {
		panic(err)
	}
	tlsConfig := &tls.Config{
		Certificates:       []tls.Certificate{cert},
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: false,
		Renegotiation:      0,
	}

	listener, err := net.Listen("tcp", servhost)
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
		go handleConn(conn, tlsConfig, psk)
	}
}

func handleConn(conn net.Conn, tlsConfig *tls.Config, psk [][]byte) {
	defer conn.Close()
	pConn := &peekConn{
		Conn: conn,
		r:    bufio.NewReader(conn),
	}
	_ = conn.SetReadDeadline(time.Now().Add(23 * time.Second))
	header, err := pConn.r.Peek(43)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		log.Printf("fallback reason=peek ip=%s err=%v", conn.RemoteAddr(), err)
		fallback(pConn)
		return
	}
	if header[0] != 0x16 || header[5] != 0x01 {
		log.Printf("fallback reason=notTLS ip=%s", conn.RemoteAddr())

		fallback(pConn)
		return
	}

	clientRandom := header[11:43]
	clientMac := clientRandom[16:32]
	key := validKey(psk, clientRandom[0:16], clientMac)
	if key == nil {
		log.Printf("fallback reason=bad mac ip=%s", conn.RemoteAddr())

		fallback(pConn)
		return
	}
	if bloomCheck(clientMac[:8]) {
		log.Printf("fallback reason=replay bloom ip=%s", conn.RemoteAddr())

		fallback(pConn)
		return
	}
	tlsConn := tls.Server(pConn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()
	state := tlsConn.ConnectionState()
	keyMat, err := state.ExportKeyingMaterial(label, key, 112)
	if err != nil {
		fmt.Printf("Error at export keying material: %v", err)
		return
	}
	key4enc := keyMat[:32]
	key4client := keyMat[32:56]
	key4server := keyMat[56:80]
	furjeSeed := keyMat[80:112]
	session, err := crypto(key4enc, key4client, key4server, furjeSeed)
	if err != nil {
		fmt.Println("Error at crypto:", err)
		return
	}
	hostBytes, err := session.recEnd(tlsConn)
	if err != nil {
		fmt.Println("Error reading target host:", err)
		return
	}
	targetHost := string(hostBytes)
	log.Printf("ok ip=%s target=%s", conn.RemoteAddr(), targetHost)
	targetConn, err := net.DialTimeout("tcp", targetHost, 6*time.Second)
	if err != nil {
		fmt.Println("Error dialing target:", err)
		return
	}
	defer targetConn.Close()
	errCh := make(chan error, 2)
	go func() {
		for {
			plain, err := session.recEnd(tlsConn)
			if err != nil {
				errCh <- err
				return
			}
			if _, err := targetConn.Write(plain); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 16384)
		for {
			n, err := targetConn.Read(buf)
			if n > 0 {
				if sendErr := session.sndEnc(tlsConn, buf[:n]); sendErr != nil {
					errCh <- sendErr
					return
				}
			}
			if err != nil {
				errCh <- err
				return
			}
		}
	}()

	<-errCh
}

func fallback(clientConn net.Conn) {
	targetConn, err := net.Dial("tcp", mirror)
	if err != nil {
		return
	}
	defer targetConn.Close()
	defer clientConn.Close()

	go func() {
		io.Copy(targetConn, clientConn)
		targetConn.Close()
	}()
	io.Copy(clientConn, targetConn)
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

func calcMac(key, packet []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(packet)
	return mac.Sum(nil)[:16]
}

func loadkeys() [][]byte {
	path := os.Getenv("PSK_FILE")
	if path == "" {
		path = "psk.key"
	}
	rawKey, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var keys [][]byte
	for i, line := range strings.Split(string(rawKey), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(line)
		if err != nil || len(b) < 32 {
			fmt.Println("PSK file error: bad key on line, skipped:\n", i+1)
			continue
		}
		keys = append(keys, b)
	}
	if len(keys) == 0 {
		fmt.Println("psk.key: no valid keys")
		os.Exit(1)
	}
	return keys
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
	w := w1 + w2*(s*s)

	fp := &furjeparams{
		Nonce:  rawNonce&0xFFFFF | 1,
		Freq1:  fr11 + fr12*fs,
		Freq2:  fr21 + fr22*fc,
		Amp1:   w,
		Amp2:   1.0 - w,
		Phase:  phase,
		Phase2: phase2,
	}

	for attempts := 0; attempts < 5; attempts++ {
		var mask [19]uint64
		unique := 0
		for step := uint64(0); step < 20; step++ {
			idx := fp.chunkSize(step) - int(ml1)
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
	return int(math.Round(ml1 + normalized*ml2))
}

func crypto(key4enc, key4client, key4server []byte, furjeSeed []byte) (*tunnel, error) {
	aead, err := chacha20poly1305.NewX(key4enc)
	if err != nil {
		return nil, err
	}
	var seedArr [32]byte
	copy(seedArr[:], furjeSeed)

	return &tunnel{
		aead:       aead,
		key4client: key4client,
		key4server: key4server,
		fp:         furjefrag(seedArr),
	}, nil
}

func makeNonce(base []byte, seq uint64) []byte {
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	copy(nonce, base)
	op := binary.BigEndian.Uint64(nonce[16:24])
	binary.BigEndian.PutUint64(nonce[16:24], op^seq)
	return nonce
}

func (t *tunnel) recEnd(uConn net.Conn) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(uConn, lenBuf[:]); err != nil {
		return nil, err
	}
	cipherLen := binary.BigEndian.Uint16(lenBuf[:])
	cipherText := make([]byte, cipherLen)
	if _, err := io.ReadFull(uConn, cipherText); err != nil {
		return nil, err
	}

	nonce := makeNonce(t.key4client, t.recvSeq)
	t.recvSeq++

	plain, err := t.aead.Open(nil, nonce, cipherText, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt failed: %w", err)
	}
	if len(plain) < 2 {
		return nil, fmt.Errorf("invalid frame")
	}
	realLen := int(binary.BigEndian.Uint16(plain[:2]))
	if 2+realLen > len(plain) {
		return nil, fmt.Errorf("corrupted payload length")
	}
	return plain[2 : 2+realLen], nil
}

func (t *tunnel) sndEnc(uConn net.Conn, plain []byte) error {
	for len(plain) > 0 {
		pSize := t.fp.chunkSize(t.sendSeq)
		take := min(len(plain), pSize)
		chunk := plain[:take]
		plain = plain[take:]
		padLen := pSize - len(chunk)

		if err := t.writeFrame(uConn, chunk, padLen); err != nil {
			return err
		}
	}
	return nil
}

func (t *tunnel) writeFrame(uConn net.Conn, data []byte, padLen int) error {
	nonce := makeNonce(t.key4server, t.sendSeq)
	t.sendSeq++

	wtt := make([]byte, 2+len(data)+padLen)
	binary.BigEndian.PutUint16(wtt[:2], uint16(len(data)))
	copy(wtt[2:], data)

	cipher := t.aead.Seal(nil, nonce, wtt, nil)
	packet := make([]byte, 2+len(cipher))
	binary.BigEndian.PutUint16(packet[:2], uint16(len(cipher)))
	copy(packet[2:], cipher)

	_, err := uConn.Write(packet)
	return err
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
