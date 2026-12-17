package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"time"
)

var httpClient = &http.Client{Timeout: 6 * time.Second}

func postJSON(client *http.Client, url string, body any) bool {
	b, err := json.Marshal(body)
	if err != nil {
		return false
	}
	resp, err := client.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		log.Printf("[http] %s -> %d", url, resp.StatusCode)
		return false
	}
	return true
}
