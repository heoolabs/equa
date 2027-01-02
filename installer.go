package main

import (
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

type DomainStat struct {
	Domain  string
	Ping    time.Duration
	Success int
}

func main() {
	fmt.Println("Запускать лучше на сервере, который будет маскироваться под сайт-донор, так как пинг будет отражать задержку с вашего компьютера до сервера, а не сервера до сайта-донора.")
	var cmd *exec.Cmd
	OS := runtime.GOOS
	ARCH := runtime.GOARCH
	_ = ARCH
	ext := ""
	if OS == "windows" {
		ext = ".exe"
	}
	equaBins := []string{"equas", "equac", "settings"}
	equaBaseURL := "https://github.com/heoolabs/equa/releases/latest/download"
	for _, name := range equaBins {
		fileName := fmt.Sprintf("%s-%s-%s%s", name, OS, ARCH, ext)
		url := fmt.Sprintf("%s/%s", equaBaseURL, fileName)
		dstPath := filepath.Join(".", name+ext)
		fmt.Printf("Скачиваю %s -> %s...\n", name, dstPath)
		if err := downloadFile(url, dstPath); err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка скачивания %s: %v\n", name, err)
			os.Exit(1)
		}
	}
	scannerAsset, ok := getScannerAssetName(OS, ARCH)
	if !ok {
		fmt.Fprintf(os.Stderr, "Платформа %s/%s для RealiTLScanner не поддерживается\n", OS, ARCH)
		os.Exit(1)
	}
	scannerURL := fmt.Sprintf("https://github.com/XTLS/RealiTLScanner/releases/download/v0.2.3/%s", scannerAsset)
	scannerDst := filepath.Join(".", "RealiTLScanner"+ext)
	fmt.Printf("Скачиваю RealiTLScanner (%s) -> %s...\n", scannerAsset, scannerDst)
	if err := downloadFile(scannerURL, scannerDst); err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка скачивания RealiTLScanner: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Готово!")
	var ipInput string
	fmt.Print("Введите IP:Port сервера: ")
	if _, err := fmt.Scanln(&ipInput); err != nil {
		fmt.Println("Ошибка ввода:", err)
		return
	}
	fmt.Println("Start scanning")
	host, port, err := net.SplitHostPort(ipInput)
	if err != nil {
		return
	}
	_ = port
	_ = host
	if OS == "windows" {
		cmd = exec.Command("./RealiTLScanner.exe", "-addr", host+"/24")
	} else {
		cmd = exec.Command("./RealiTLScanner", "-addr", host+"/24")
	}
	if err := cmd.Run(); err != nil {
		fmt.Println("cmd Run error", err)
		return
	}
	cmd.Stdin = os.Stdin
	cmd.Stderr = os.Stderr
	cmd.Stdout = os.Stdout
	file, err := os.Open("out.csv")
	if err != nil {
		fmt.Println("Ошибка открытия out.csv:", err)
		return
	}
	defer file.Close()
	reCA := regexp.MustCompile(`DigiCert|GlobalSign|Sectigo|GoDaddy|Amazon|Google Trust|Entrust|Let's Encrypt|ZeroSSL|Debian`)
	reBad := regexp.MustCompile(`(?i)(^\*\.|^[0-9]{4,}\.|\.(icu|top|xyz|tk|ml|ga|cf|gq|buzz|pw|click|link|nip\.io|sslip\.io|xip\.io|ip-ns\.net)$|\d+\.\d+\.\d+|^web[0-9]|^erb[0-9]|^ip-[0-9]|duckdns|no-ip|ddns|dynu|free-|setup-|reverse-|sni-|default|fastly|^panel\.|^cpanel\.|^webmail\.|[0-9a-f]{10,})`)
	reFakeTargets := regexp.MustCompile(`(?i)(cloudflare|google|youtube|microsoft|apple|amazon|aws|github|yandex|vk\.com|userapi|telegram|whatsapp|facebook|instagram)`)
	records, err := csv.NewReader(file).ReadAll()
	if err != nil {
		fmt.Println("Ошибка чтения CSV:", err)
		return
	}
	var domains []string
	for _, row := range records {
		if len(row) < 10 {
			continue
		}
		proto := strings.TrimSpace(row[2])
		alpn := strings.TrimSpace(row[3])
		domain := strings.TrimSpace(row[8])
		issuer := strings.TrimSpace(row[9])
		if proto == "TLS 1.3" && alpn == "h2" && reCA.MatchString(issuer) && !reBad.MatchString(domain) {
			if strings.Contains(issuer, "Let's Encrypt") && reFakeTargets.MatchString(domain) {
				continue
			}
			domains = append(domains, domain)
		}
	}
	if len(domains) == 0 {
		fmt.Println("Подходящих доменов не найдено.")
		return
	}
	checkAndPrintDomains(domains)
	if OS == "windows" {
		cmd = exec.Command("./settings.exe")
	} else {
		cmd = exec.Command("./settings")
	}
	cmd.Stdin = os.Stdin
	cmd.Stderr = os.Stderr
	cmd.Stdout = os.Stdout
	if err := cmd.Run(); err != nil {
		return
	}
}

func getScannerAssetName(goos, goarch string) (string, bool) {
	switch goos + "/" + goarch {
	case "linux/amd64":
		return "RealiTLScanner-linux-amd64", true
	case "linux/arm64", "android/arm64":
		return "RealiTLScanner-linux-arm64", true
	case "windows/amd64":
		return "RealiTLScanner-windows-64.exe", true
	default:
		return "", false
	}
}

func downloadFile(url, dstPath string) error {
	resp, err := http.Get(url)
	if err != nil {
		return fmt.Errorf("ошибка запроса: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("неверный статус ответа (%s)", resp.Status)
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return fmt.Errorf("ошибка создания папки: %w", err)
	}
	tmpPath := dstPath + ".tmp"
	out, err := os.Create(tmpPath)
	if err != nil {
		return fmt.Errorf("ошибка создания файла: %w", err)
	}
	if _, err := io.Copy(out, resp.Body); err != nil {
		out.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("ошибка записи: %w", err)
	}
	out.Close()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			os.Remove(tmpPath)
			return fmt.Errorf("ошибка chmod: %w", err)
		}
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("ошибка перемещения: %w", err)
	}
	return nil

}

func checkAndPrintDomains(domains []string) []DomainStat {
	var stats []DomainStat
	fmt.Printf("Проверяем %d кандидатов...\n\n", len(domains))
	for _, domain := range domains {
		var total time.Duration
		success := 0
		for i := 0; i < 3; i++ {
			start := time.Now()
			conn, err := net.DialTimeout("tcp", domain+":443", 2*time.Second)
			if err == nil {
				total += time.Since(start)
				conn.Close()
				success++
			}
		}
		if success > 0 {
			stats = append(stats, DomainStat{
				Domain:  domain,
				Ping:    total / time.Duration(success),
				Success: success,
			})
		}
	}
	sort.Slice(stats, func(i, j int) bool {
		return stats[i].Ping < stats[j].Ping
	})
	fmt.Println("№  | Пинг   | Ответы | Домен")
	fmt.Println("---|--------|--------|-----------------------------------------")
	for i, s := range stats {
		fmt.Printf("%-2d | %-6v | %d/3    | %s\n", i+1, s.Ping.Round(time.Millisecond), s.Success, s.Domain)
	}
	return stats
}
