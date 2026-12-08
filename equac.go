package main

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/chacha20poly1305"
)

var (
	fr11, fr12 float64 = 0.3, 1.24
	fr21, fr22 float64 = 1.25, 2.30
	w1, w2     float64 = 0.35, 0.30
	ml1, ml2   float64 = 47, 1153
	servIp     string
	sniHost    string
	shost      string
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

const (
	label string = "equa-v1"
)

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

func main() {
	flag.StringVar(&servIp, "sIp", "127.0.0.1", "ip of your server")
	flag.StringVar(&sniHost, "sn", "example.com", "server name")
	flag.StringVar(&shost, "sh", "127.0.0.1:51226", "socks port")
	flag.Parse()
	psk := loadPSK()
	cert, err := os.ReadFile("server.crt")
	if err != nil {
		panic(err)
	}
	CAcertPool := x509.NewCertPool()
	if !CAcertPool.AppendCertsFromPEM(cert) {
		panic("Error at appending cert to RootCA")
	}
	socksListener, err := net.Listen("tcp", shost)
	if err != nil {
		fmt.Println("Socks listener error:", err)
		os.Exit(1)
	}
	defer socksListener.Close()

	for {
		conn, err := socksListener.Accept()
		if err != nil {
			fmt.Println("Error at accept connection:", err)
			continue
		}
		go cHandle(conn, psk, CAcertPool)
	}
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

func calcMac(key, packet []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(packet)
	return mac.Sum(nil)[:16]
}

func loadPSK() []byte {
	path := os.Getenv("PSK_FILE")
	if path == "" {
		path = "psk.key"
	}
	rawKey, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(rawKey)))
	if err != nil || len(b) < 32 {
		fmt.Printf("PSK file error: %v", err)
		panic(err)
	}
	return b
}

func cHandle(sConn net.Conn, psk []byte, cert *x509.CertPool) {
	defer sConn.Close()
	host, err := parseSocks(sConn)
	if err != nil {
		fmt.Println("Parsing socks error:", err)
		return
	}

	utlsConfig := &utls.Config{
		ServerName:         sniHost,
		MinVersion:         utls.VersionTLS13,
		MaxVersion:         utls.VersionTLS13,
		RootCAs:            cert,
		InsecureSkipVerify: false,
		Renegotiation:      0,
	}

	conn, err := net.Dial("tcp", servIp)
	if err != nil {
		fmt.Printf("Error at tls dial: %v", err)
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	uConn := utls.UClient(conn, utlsConfig, utls.HelloFirefox_148)
	if err := uConn.BuildHandshakeState(); err != nil {
		fmt.Printf("Error at build handshake: %v", err)
		uConn.Close()
		return
	}
	defer uConn.Close()
	var random = make([]byte, 32)
	copy(random, uConn.HandshakeState.Hello.Random)
	mac := calcMac(psk, random[:16])
	copy(random[16:32], mac)
	copy(uConn.HandshakeState.Hello.Random, random)
	if err := uConn.Handshake(); err != nil {
		fmt.Printf("Error at handshake: %v", err)
		return
	}
	utlsConfig.Renegotiation = utls.RenegotiateNever
	state := uConn.ConnectionState()
	keyMat, err := state.ExportKeyingMaterial(label, psk, 112)
	if err != nil {
		fmt.Printf("Error at export keying material: %v\n", err)
		return
	}
	key4enc := keyMat[:32]
	key4client := keyMat[32:56]
	key4server := keyMat[56:80]
	furjeSeed := keyMat[80:112]
	crypt, err := crypto(key4enc, key4client, key4server, furjeSeed)
	if err != nil {
		fmt.Println("Error at crypto:", err)
		return
	}
	if err := crypt.sndEnc(uConn, []byte(host)); err != nil {
		return
	}
	errCh := make(chan error, 2)
	go func() {
		buf := make([]byte, 16384)
		for {
			n, err := sConn.Read(buf)
			if n > 0 {
				if sendErr := crypt.sndEnc(uConn, buf[:n]); sendErr != nil {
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
	go func() {
		for {
			plain, err := crypt.recEnd(uConn)
			if err != nil {
				errCh <- err
				return
			}
			if _, writeErr := sConn.Write(plain); writeErr != nil {
				errCh <- writeErr
				return
			}
		}
	}()
	<-errCh
}

func parseSocks(cConn net.Conn) (string, error) {
	var buf [257]byte
	if _, err := io.ReadFull(cConn, buf[:2]); err != nil {
		return "", err
	}
	if buf[0] != 0x05 {
		return "", errors.New("not socks")
	}
	if _, err := io.ReadFull(cConn, buf[:buf[1]]); err != nil {
		return "", err
	}
	if _, err := cConn.Write([]byte{0x05, 0x00}); err != nil {
		return "", err
	}

	if _, err := io.ReadFull(cConn, buf[:4]); err != nil {
		return "", err
	}
	if buf[1] != 0x01 {
		fmt.Printf("unsupported socks command: %v\n", buf[1])
		cConn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", errors.New("unsupported socks command")
	}

	var host string
	switch buf[3] {
	case 0x01:
		if _, err := io.ReadFull(cConn, buf[:4]); err != nil {
			return "", err
		}
		host = net.IP(buf[:4]).String()
	case 0x03:
		if _, err := io.ReadFull(cConn, buf[:1]); err != nil {
			return "", err
		}
		dLen := buf[0]
		if _, err := io.ReadFull(cConn, buf[:dLen]); err != nil {
			return "", err
		}
		host = string(buf[:dLen])
	case 0x04:
		if _, err := io.ReadFull(cConn, buf[:16]); err != nil {
			return "", err
		}
		host = net.IP(buf[:16]).String()
	default:
		return "", errors.New("invalid socks")
	}

	if _, err := io.ReadFull(cConn, buf[:2]); err != nil {
		return "", err
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(buf[:2])))

	if _, err := cConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, port), nil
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
	nonce := makeNonce(t.key4client, t.sendSeq)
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
