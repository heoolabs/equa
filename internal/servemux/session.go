package serve

import (
	"crypto/cipher"
	"encoding/binary"
	"io"
	"log"
	"math"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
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

type Session struct {
	conn    net.Conn
	mu      sync.Mutex
	wmu     sync.Mutex
	streams map[uint32]*Stream
	crypt   *Crypt
	Cfg     *Config
	Used    int
}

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

type Stream struct {
	in   chan []byte
	done chan struct{}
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

func ServeSession(conn net.Conn, ekm []byte, cfg *Config) {
	var seedArr [32]byte
	copy(seedArr[:], ekm[80:112])
	aead, err := chacha20poly1305.NewX(ekm[:32])
	if err != nil {
		log.Printf("cipher init err ip=%s err=%v", conn.RemoteAddr(), err)
		return
	}
	crypt := &Crypt{
		aead:       aead,
		key4enc:    ekm[:32],
		key4client: ekm[32:56],
		key4server: ekm[56:80],
		fp:         furjefrag(seedArr, cfg),
	}
	s := &Session{
		conn:    conn,
		streams: make(map[uint32]*Stream),
		crypt:   crypt,
		Cfg:     cfg,
	}
	defer s.closeAll()
	for {
		var bodySize int
		s.crypt.fp.Mu.Lock()
		if s.crypt.fp.Seq >= 20 {
			bodySize = 4096
		} else {
			bodySize = s.crypt.fp.chunkSize(s.crypt.fp.Seq, cfg)
			s.crypt.fp.Seq++
		}
		s.crypt.fp.Mu.Unlock()
		frameLen := bodySize + s.crypt.aead.Overhead()
		inner := make([]byte, frameLen)
		if _, err := io.ReadFull(conn, inner); err != nil {
			log.Printf("session end ip=%s err=%v", conn.RemoteAddr(), err)
			return
		}
		nonce := makeNonce(s.crypt.key4client, s.crypt.recvSeq)
		s.crypt.recvSeq++
		plaintext, err := s.crypt.aead.Open(inner[:0], nonce[:], inner, nil)
		if err != nil {
			log.Printf("decrypt err ip=%s err=%v", conn.RemoteAddr(), err)
			return
		}
		command := plaintext[0]
		kind := plaintext[1]
		id := binary.BigEndian.Uint32(plaintext[2:6])
		dataLen := int(binary.BigEndian.Uint16(plaintext[6:8]))
		if headerSize+dataLen > len(plaintext) {
			log.Printf("invalid dataLen=%d frame=%d ip=%s", dataLen, len(plaintext), conn.RemoteAddr())
			return
		}
		data := plaintext[8 : 8+dataLen]
		s.Used++
		if command == FAKE {
			continue
		}
		s.mu.Lock()
		st := s.streams[id]
		switch {
		case command == SYN && st == nil:
			st = &Stream{in: make(chan []byte, 128), done: make(chan struct{})}
			s.streams[id] = st
			network := "tcp"
			if kind == UDP {
				network = "udp"
			}
			go s.runStream(id, st, kind, network, string(data))
		case command == CLOSE && st != nil:
			delete(s.streams, id)
			close(st.in)
		}
		s.mu.Unlock()
		if command == DATA && st != nil {
			payload := make([]byte, len(data))
			copy(payload, data)
			select {
			case st.in <- payload:
			case <-st.done:
			}
		}
	}
}

func (s *Session) runStream(id uint32, st *Stream, kind byte, network, addr string) {
	defer func() {
		close(st.done)
		s.mu.Lock()
		if s.streams[id] == st {
			delete(s.streams, id)
		}
		s.mu.Unlock()
		s.send(CLOSE, id, kind, nil)
	}()
	target, err := net.DialTimeout(network, addr, 8*time.Second)
	if err != nil {
		log.Printf("stream=%08x dial %s err=%v", id, addr, err)
		return
	}
	defer target.Close()
	log.Printf("stream=%08x open %s", id, addr)
	go func() {
		defer target.Close()
		for {
			select {
			case data, ok := <-st.in:
				if !ok {
					return
				}
				if _, err := target.Write(data); err != nil {
					return
				}
			case <-st.done:
				return
			}
		}
	}()
	size := 16 * 1024
	if kind == UDP {
		size = 65535
	}
	buf := make([]byte, size)
	for {
		n, err := target.Read(buf)
		if n > 0 {
			if s.send(DATA, id, kind, buf[:n]) != nil {
				return
			}
		}
		if err != nil {
			log.Printf("stream=%08x end err=%v", id, err)
			return
		}
	}
}

func (s *Session) send(command byte, id uint32, kind byte, data []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	for {
		var bodySize int
		if s.crypt.sendSeq >= 20 {
			bodySize = 4096
		} else {
			bodySize = s.crypt.fp.chunkSize(s.crypt.sendSeq, s.Cfg)
		}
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
		if s.crypt != nil {
			overhead = s.crypt.aead.Overhead()
		}
		buf := make([]byte, bodySize+overhead)
		buf[0] = command
		buf[1] = kind
		binary.BigEndian.PutUint32(buf[2:6], id)
		binary.BigEndian.PutUint16(buf[6:8], uint16(len(chunk)))
		copy(buf[8:8+len(chunk)], chunk)

		if s.crypt != nil {
			nonce := makeNonce(s.crypt.key4server, s.crypt.sendSeq)
			s.crypt.sendSeq++
			plaintext := buf[:bodySize]
			s.crypt.aead.Seal(plaintext[:0], nonce[:], plaintext, nil)
		}
		if _, err := s.conn.Write(buf); err != nil {
			return err
		}
		if len(data) == 0 {
			return nil
		}
	}
}

func (s *Session) closeAll() {
	s.conn.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, st := range s.streams {
		delete(s.streams, id)
		close(st.in)
	}
}

func makeNonce(base []byte, seq uint64) [24]byte {
	var nonce [24]byte
	copy(nonce[:], base)
	op := binary.BigEndian.Uint64(nonce[16:24])
	binary.BigEndian.PutUint64(nonce[16:24], op^seq)
	return nonce
}

func furjefrag(bytes [32]byte, cfg *Config) *furjeparams {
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
			idx := fp.chunkSize(step, cfg) - int(cfg.PaddingParams.MinLen)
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

func (fp *furjeparams) chunkSize(step uint64, cfg *Config) int {
	t := float64(fp.Nonce*step) / math.Pi
	wave := fp.Amp1*math.Sin(t*fp.Freq1+fp.Phase) + fp.Amp2*math.Cos(t*fp.Freq2+fp.Phase2)
	normalized := (wave + 1.0) / 2.0
	return int(math.Round(float64(cfg.PaddingParams.MinLen) + normalized*float64(cfg.PaddingParams.MaxLen)))
}
