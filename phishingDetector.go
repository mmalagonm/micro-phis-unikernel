package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
)

type Result struct {
	Score      int      `json:"score"`
	Level      string   `json:"level"`
	Flags      []string `json:"flags"`
	Details    map[string]string `json:"details"`
}

func containsAny(s string, patterns ...string) bool {
	for _, p := range patterns {
		if strings.Contains(strings.ToLower(s), p) {
			return true
		}
	}
	return false
}

func analyze(headers string) Result {
	lines := strings.Split(headers, "\n")

	var (
		score   = 0
		flags   []string
		details = map[string]string{}
	)

	var from, replyTo, returnPath string
	var received []string
	var spf, dkim, dmarc string

	reIP := regexp.MustCompile(`\[(\d+\.\d+\.\d+\.\d+)\]`)

	// Parse básico
	for _, line := range lines {
		l := strings.TrimSpace(line)

		if strings.HasPrefix(strings.ToLower(l), "from:") {
			from = l
		}
		if strings.HasPrefix(strings.ToLower(l), "reply-to:") {
			replyTo = l
		}
		if strings.HasPrefix(strings.ToLower(l), "return-path:") {
			returnPath = l
		}
		if strings.HasPrefix(strings.ToLower(l), "received:") {
			received = append(received, l)
		}
		if strings.Contains(strings.ToLower(l), "received-spf:") {
			spf = l
		}
		if strings.Contains(strings.ToLower(l), "dkim-signature:") {
			dkim = l
		}
		if strings.Contains(strings.ToLower(l), "dmarc") {
			dmarc = l
		}
	}

	// 1. SPF fail
	if containsAny(spf, "fail", "softfail") {
		flags = append(flags, "SPF sospechoso")
		score += 2
	}
	details["spf"] = spf

	// 2. DKIM missing
	if dkim == "" {
		flags = append(flags, "No DKIM")
		score += 2
	}
	details["dkim"] = dkim

	// 3. DMARC missing
	if dmarc == "" {
		flags = append(flags, "No DMARC")
		score += 1
	}
	details["dmarc"] = dmarc

	// 4. From vs Reply-To
	if replyTo != "" && from != replyTo {
		flags = append(flags, "From != Reply-To")
		score += 2
	}
	details["from"] = from
	details["reply_to"] = replyTo

	// 5. Return-Path mismatch
	if returnPath != "" && from != returnPath {
		flags = append(flags, "Return-Path distinto")
		score += 1
	}
	details["return_path"] = returnPath

	// 6. IP privada en Received
	privateIP := false
	for _, r := range received {
		matches := reIP.FindAllStringSubmatch(r, -1)
		for _, m := range matches {
			ip := m[1]
			if strings.HasPrefix(ip, "10.") ||
				strings.HasPrefix(ip, "192.168.") ||
				strings.HasPrefix(ip, "127.") ||
				strings.HasPrefix(ip, "172.") {
				flags = append(flags, "IP privada en Received")
				score += 2
				privateIP = true
				break
			}
		}
		if privateIP {
			break
		}
	}

	// 7. Muchos Received
	if len(received) > 10 {
		flags = append(flags, "Demasiados saltos")
		score += 1
	}
	details["received_count"] = string(len(received) + '0') // simple

	// Nivel final (igual que tu bash)
	level := "OK"
	if score >= 6 {
		level = "ALTO RIESGO"
	} else if score >= 3 {
		level = "SOSPECHOSO"
	}

	return Result{
		Score:   score,
		Level:   level,
		Flags:   flags,
		Details: details,
	}
}

func handler(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "error reading body", 500)
		return
	}

	result := analyze(string(body))

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func main() {
	http.HandleFunc("/analyze", handler)

	log.Println("Listening on :8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}
