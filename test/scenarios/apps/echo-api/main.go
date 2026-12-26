/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// echo-api: minimal HTTP server for scenario testing.
// Reads DATABASE_URL, REDIS_URL, NATS_URL from environment,
// provides health/status/connectivity endpoints.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	_ "github.com/lib/pq"
	"github.com/nats-io/nats.go"
	"github.com/redis/go-redis/v9"
)

type BackendStatus struct {
	DB    string `json:"db"`
	Cache string `json:"cache"`
	Queue string `json:"queue"`
}

var (
	mu     sync.RWMutex
	status BackendStatus

	dbConn   *sql.DB
	rdClient *redis.Client
	natsConn *nats.Conn
	lastMsg  string
)

// connect tries each backend until it answers: a database takes minutes to start, and the pod
// starts as soon as the Secret is there.
func connect() {
	go keepTrying("database", os.Getenv("DATABASE_URL"), func(state string) { status.DB = state }, func(url string) error {
		db, err := sql.Open("postgres", url)
		if err != nil {
			return err
		}
		if err := db.Ping(); err != nil {
			db.Close()
			return err
		}
		dbConn = db
		return nil
	})
	go keepTrying("cache", os.Getenv("REDIS_URL"), func(state string) { status.Cache = state }, func(url string) error {
		opt, err := redis.ParseURL(url)
		if err != nil {
			return err
		}
		client := redis.NewClient(opt)
		if err := client.Ping(context.Background()).Err(); err != nil {
			client.Close()
			return err
		}
		rdClient = client
		return nil
	})
	go keepTrying("queue", os.Getenv("NATS_URL"), func(state string) { status.Queue = state }, func(url string) error {
		conn, err := nats.Connect(url)
		if err == nil {
			natsConn = conn
		}
		return err
	})
}

func keepTrying(what, url string, set func(state string), try func(url string) error) {
	report := func(state string) {
		mu.Lock()
		defer mu.Unlock()
		set(state)
	}
	if url == "" {
		report("not-configured")
		return
	}
	for {
		err := try(url)
		if err == nil {
			break
		}
		log.Printf("No connection to the %s: %v", what, err)
		report("error")
		time.Sleep(3 * time.Second)
	}
	log.Printf("Connected to the %s", what)
	report("ok")
}

func healthz(w http.ResponseWriter, r *http.Request) {
	mu.RLock()
	s := status
	mu.RUnlock()

	healthy := true
	if os.Getenv("DATABASE_URL") != "" && s.DB != "ok" {
		healthy = false
	}
	if os.Getenv("REDIS_URL") != "" && s.Cache != "ok" {
		healthy = false
	}
	if os.Getenv("NATS_URL") != "" && s.Queue != "ok" {
		healthy = false
	}

	if healthy {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	} else {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, "degraded")
	}
}

func statusHandler(w http.ResponseWriter, r *http.Request) {
	mu.RLock()
	s := status
	mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s)
}

func envHandler(w http.ResponseWriter, r *http.Request) {
	env := map[string]string{}
	for _, e := range os.Environ() {
		parts := strings.SplitN(e, "=", 2)
		key := parts[0]
		// Skip secrets
		if strings.Contains(strings.ToLower(key), "password") ||
			strings.Contains(strings.ToLower(key), "secret") ||
			strings.Contains(strings.ToLower(key), "token") {
			continue
		}
		if len(parts) == 2 {
			env[key] = parts[1]
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(env)
}

func writeDB(w http.ResponseWriter, r *http.Request) {
	if dbConn == nil {
		http.Error(w, "database not connected", http.StatusServiceUnavailable)
		return
	}
	_, err := dbConn.ExecContext(r.Context(),
		"CREATE TABLE IF NOT EXISTS echo_rows (id SERIAL, ts TIMESTAMP DEFAULT NOW())")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, err = dbConn.ExecContext(r.Context(), "INSERT INTO echo_rows DEFAULT VALUES")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	fmt.Fprintln(w, "ok")
}

func readDB(w http.ResponseWriter, r *http.Request) {
	if dbConn == nil {
		http.Error(w, "database not connected", http.StatusServiceUnavailable)
		return
	}
	var count int
	err := dbConn.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM echo_rows").Scan(&count)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	fmt.Fprintf(w, "rows: %d\n", count)
}

func publish(w http.ResponseWriter, r *http.Request) {
	if natsConn == nil {
		http.Error(w, "nats not connected", http.StatusServiceUnavailable)
		return
	}
	msg := fmt.Sprintf("hello from echo-api at %s", time.Now().Format(time.RFC3339))
	if err := natsConn.Publish("echo.messages", []byte(msg)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("Published to NATS: %s", msg)
	fmt.Fprintln(w, "published")
}

func subscribe(w http.ResponseWriter, r *http.Request) {
	if natsConn == nil {
		http.Error(w, "nats not connected", http.StatusServiceUnavailable)
		return
	}
	sub, err := natsConn.SubscribeSync("echo.messages")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer sub.Unsubscribe()
	msg, err := sub.NextMsg(2 * time.Second)
	if err != nil {
		http.Error(w, "no message: "+err.Error(), http.StatusRequestTimeout)
		return
	}
	log.Printf("Received from NATS: %s", string(msg.Data))
	fmt.Fprintf(w, "received: %s\n", string(msg.Data))
}

func cacheSet(w http.ResponseWriter, r *http.Request) {
	if rdClient == nil {
		http.Error(w, "cache not connected", http.StatusServiceUnavailable)
		return
	}
	key := "echo:last-set"
	val := time.Now().Format(time.RFC3339)
	if err := rdClient.Set(r.Context(), key, val, time.Hour).Err(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	fmt.Fprintln(w, "ok")
}

func main() {
	connect()

	http.HandleFunc("/healthz", healthz)
	http.HandleFunc("/status", statusHandler)
	http.HandleFunc("/env", envHandler)
	http.HandleFunc("/write-db", writeDB)
	http.HandleFunc("/read-db", readDB)
	http.HandleFunc("/publish", publish)
	http.HandleFunc("/subscribe", subscribe)
	http.HandleFunc("/cache-set", cacheSet)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	log.Printf("echo-api listening on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}
