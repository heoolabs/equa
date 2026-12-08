package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
)

func main() {
	path := filepath()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Println("open file error: ", err)
		os.Exit(1)
	}
	file.Chmod(0o600)
	defer file.Close()
	b := make([]byte, 32)
	rand.Read(b)
	file.WriteString(base64.RawURLEncoding.EncodeToString(b) + "\n")
	fmt.Println("key created succesfully, copy them to client or server")
}

func filepath() string {
	path := os.Getenv("PSK_FILE")
	if path == "" {
		return "psk.key"
	}
	return path
}
