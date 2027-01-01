package certgen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

const (
	handshakePrefix = 3
	tls13Prefix     = 2
)

type Bundle struct {
	TLSCert tls.Certificate
	CertPEM []byte
	KeyPEM  []byte
}

type donorInfo struct {
	PayloadLen int
	SerialHex  string
}

func Generate(sni string) (*Bundle, error) {
	info, err := getDonorInfo(sni)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch original cert: %w", err)
	}
	return generateWithLen(sni, info.PayloadLen)
}

func generateWithLen(sni string, targetLen int) (*Bundle, error) {
	fmt.Printf("Target cert payload length for %s: %d bytes\n", sni, targetLen)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	ski := sha1.Sum(pubBytes)
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: sni},
		Issuer: pkix.Name{
			Country:      []string{"US"},
			Organization: []string{"Let's Encrypt"},
			CommonName:   "E6",
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(89 * 24 * time.Hour),
		SubjectKeyId:          ski[:],
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              []string{sni},
	}
	baseDer, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	finalDer := baseDer
	if targetLen > len(baseDer) {
		padSize := max(1, targetLen-len(baseDer)-16)
		for range 15 {
			ext, err := createDummyExt(padSize)
			if err != nil {
				return nil, err
			}
			template.ExtraExtensions = []pkix.Extension{ext}
			finalDer, err = x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
			if err != nil {
				return nil, err
			}
			diff := targetLen - len(finalDer)
			if diff == 0 {
				break
			}
			padSize += diff
			if padSize < 1 {
				break
			}
		}
	}
	fmt.Printf("Generated DER cert length: %d bytes (diff: %d)\n", len(finalDer), targetLen-len(finalDer))
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: finalDer,
	})
	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: privBytes,
	})
	return &Bundle{
		TLSCert: tls.Certificate{
			Certificate: [][]byte{finalDer},
			PrivateKey:  priv,
		},
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

func FromPEM(certPEM, keyPEM []byte) (*Bundle, error) {
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse X509 key pair: %w", err)
	}
	return &Bundle{
		TLSCert: tlsCert,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

func LoadOrCreate(certPath, keyPath, sni string) (*Bundle, error) {
	donorMetaPath := certPath + ".donor"
	info, donorErr := getDonorInfo(sni)
	if donorErr != nil {
		fmt.Printf("[certgen] Warning: failed to reach donor %s: %v\n", sni, donorErr)
	}
	if _, err := os.Stat(certPath); err == nil {
		if b, err := loadFromDisk(certPath, keyPath); err == nil {
			savedSerialBytes, _ := os.ReadFile(donorMetaPath)
			savedSerial := string(savedSerialBytes)
			if donorErr != nil {
				fmt.Printf("[certgen] Loaded cached certificate for %s (donor unreachable)\n", sni)
				return b, nil
			}
			if savedSerial == info.SerialHex {
				fmt.Printf("[certgen] Donor certificate for %s unchanged (serial: %s), using local cert\n", sni, info.SerialHex)
				return b, nil
			}
			fmt.Printf("[certgen] Donor certificate updated for %s! Serial changed: %s -> %s. Regenerating...\n",
				sni, savedSerial, info.SerialHex)
		}
	} else {
		fmt.Printf("[certgen] Local certificate not found at %s. Generating new one for %s...\n", certPath, sni)
	}
	if donorErr != nil {
		return nil, fmt.Errorf("failed to fetch donor cert and no valid local cache: %w", donorErr)
	}
	b, err := generateWithLen(sni, info.PayloadLen)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(certPath, b.CertPEM, 0644); err != nil {
		return nil, fmt.Errorf("failed to write cert file: %w", err)
	}
	if err := os.WriteFile(keyPath, b.KeyPEM, 0644); err != nil {
		return nil, fmt.Errorf("failed to write key file: %w", err)
	}
	_ = os.WriteFile(donorMetaPath, []byte(info.SerialHex), 0644)
	fmt.Printf("[certgen] Saved new certificate to %s (new length: %d bytes, donor serial: %s)\n",
		certPath, len(b.TLSCert.Certificate[0]), info.SerialHex)
	if err := os.WriteFile(certPath, b.CertPEM, 0600); err != nil {
		return nil, fmt.Errorf("failed to write cert file: %w", err)
	}
	if err := os.WriteFile(keyPath, b.KeyPEM, 0644); err != nil {
		return nil, fmt.Errorf("failed to write key file: %w", err)
	}
	if err := os.WriteFile(donorMetaPath, []byte(info.SerialHex), 0644); err != nil {
		return nil, fmt.Errorf("failed to write donor meta file: %w", err)
	}

	stat, _ := os.Stat(certPath)
	fmt.Printf("[certgen] Verified on disk: %s | modTime=%s | size=%d | firstLine=%s\n",
		certPath, stat.ModTime().Format("15:04:05.000"), stat.Size(), string(b.CertPEM[28:52]))
	return b, nil
}

func loadFromDisk(certPath, keyPath string) (*Bundle, error) {
	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	return &Bundle{
		TLSCert: tlsCert,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

func createDummyExt(size int) (pkix.Extension, error) {
	junk := make([]byte, size)
	if _, err := rand.Read(junk); err != nil {
		return pkix.Extension{}, err
	}
	val, err := asn1.Marshal(junk)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{
		Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
		Value: val,
	}, nil
}

func getDonorInfo(host string) (donorInfo, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, "443"), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
	})
	if err != nil {
		return donorInfo{}, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return donorInfo{}, errors.New("server returned no certificates")
	}
	totalLen := 0
	for _, cert := range state.PeerCertificates {
		totalLen += handshakePrefix + len(cert.Raw)
		if state.Version == tls.VersionTLS13 {
			totalLen += tls13Prefix
		}
	}
	overhead := handshakePrefix
	if state.Version == tls.VersionTLS13 {
		overhead += tls13Prefix
	}
	return donorInfo{
		PayloadLen: totalLen - overhead,
		SerialHex:  state.PeerCertificates[0].SerialNumber.Text(16),
	}, nil
}
