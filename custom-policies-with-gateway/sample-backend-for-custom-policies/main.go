package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
)

type User struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

type Document struct {
	ID      int    `json:"id"`
	Title   string `json:"title"`
	Content string `json:"content"`
}

type EchoResponse struct {
	ReceivedBody    string            `json:"received_body"`
	ReceivedHeaders map[string]string `json:"received_headers"`
}

var users = []User{
	{ID: 1, Name: "Alice Johnson", Email: "alice@example.com", Password: "password123", Role: "admin"},
	{ID: 2, Name: "Bob Smith", Email: "bob@example.com", Password: "password456", Role: "user"},
	{ID: 3, Name: "Carol White", Email: "carol@example.com", Password: "mypassword!", Role: "user"},
}

var documents = []Document{
	{ID: 1, Title: "Onboarding Guide", Content: "Welcome to the team. Your initial password is Welcome@2024. Please change it on first login."},
	{ID: 2, Title: "System Architecture", Content: "The system uses JWT tokens for auth. The password for the DB is stored in Vault."},
	{ID: 3, Title: "Meeting Notes", Content: "Discussed Q2 roadmap and team structure. No sensitive items."},
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func handleUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func handleUserByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var id int
	fmt.Sscanf(r.PathValue("id"), "%d", &id)
	for _, u := range users {
		if u.ID == id {
			writeJSON(w, http.StatusOK, u)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
}

func handleDocuments(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, documents)
}

func handleEcho(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}

	headers := map[string]string{}
	for key := range r.Header {
		headers[key] = r.Header.Get(key)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"received_body":    body,
		"received_headers": headers,
		"message":          "Echo from backend — policy has not blocked this request",
	})
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func main() {
	mux := http.NewServeMux()

	mux.HandleFunc("/health", handleHealth)
	mux.HandleFunc("/users", handleUsers)
	mux.HandleFunc("/users/{id}", handleUserByID)
	mux.HandleFunc("/documents", handleDocuments)
	mux.HandleFunc("/echo", handleEcho)

	addr := ":8787"
	log.Printf("Sample backend listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}
