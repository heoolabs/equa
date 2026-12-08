package main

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
	"flag"
	"fmt"
	"math/big"
	"os"
	"time"
)

func main() {
	var sni string
	flag.StringVar(&sni, "sni", "google.com", "server name indication")
	flag.Parse()

	targetLen, err := getOriginalCertLength(sni)
	if err != nil {
		panic(fmt.Sprintf("Failed to receive original cert: %v", err))
	}
	fmt.Printf("Target cert payload length for %s: %d bytes\n", sni, targetLen)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		panic(err)
	}
	ski := sha1.Sum(pubBytes)

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		panic(err)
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
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{sni},
	}

	baseDer, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		panic(err)
	}

	finalDer := baseDer
	if targetLen > len(baseDer) {
		padSize := max(1, targetLen-len(baseDer)-16)
		for i := 0; i < 15; i++ {
			template.ExtraExtensions = []pkix.Extension{createDummyExt(padSize)}
			finalDer, err = x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
			if err != nil {
				panic(err)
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

	if err := savePEM("server.crt", "CERTIFICATE", finalDer, 0644); err != nil {
		panic(err)
	}

	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		panic(err)
	}
	if err := savePEM("server.key", "EC PRIVATE KEY", privBytes, 0600); err != nil {
		panic(err)
	}
}

func savePEM(filename, blockType string, bytes []byte, perm os.FileMode) error {
	f, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: blockType, Bytes: bytes})
}

func getOriginalCertLength(host string) (int, error) {
	conn, err := tls.Dial("tcp", host+":443", &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
	})
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	certs := state.PeerCertificates
	if len(certs) == 0 {
		return 0, fmt.Errorf("server returned no certificates")
	}

	totalLen := 0
	for _, cert := range certs {
		totalLen += 3 + len(cert.Raw)
		if state.Version == tls.VersionTLS13 {
			totalLen += 2
		}
	}

	overhead := 3
	if state.Version == tls.VersionTLS13 {
		overhead += 2
	}

	return totalLen - overhead, nil
}

func createDummyExt(size int) pkix.Extension {
	junk := make([]byte, size)
	_, _ = rand.Read(junk)
	val, _ := asn1.Marshal(junk)
	return pkix.Extension{
		Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
		Value: val,
	}
}
