package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/golang-jwt/jwt/v5"
	_ "github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var db *sql.DB
var jwtKey = []byte("ooJBoo_Super_Secret_Key_2026") // In production, store this in an environment variable

// ---------------- PROMETHEUS METRICS ----------------

var (
	ldapLoginsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "edms_ldap_logins_total",
		Help: "Total LDAP login attempts by result (success or failure)",
	}, []string{"result"})

	fileUploadsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "edms_file_uploads_total",
		Help: "Total number of documents uploaded to EDMS",
	})

	httpRequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "edms_http_requests_total",
		Help: "Total HTTP requests handled by the EDMS backend",
	}, []string{"path", "method"})
)

type User struct {
	ID   string `json:"user_id"`
	Name string `json:"name"`
	Age  int    `json:"age"`
	City string `json:"city"`
}

type File struct {
	ID   int    `json:"file_id"`
	Name string `json:"file_name"`
}

type Folder struct {
	ID    int    `json:"folder_id"`
	Name  string `json:"folder_name"`
	Files []File `json:"files"`
}

type FolderRequest struct {
	UserID     string `json:"user_id"`
	FolderName string `json:"folder_name"`
}

type Credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func main() {
	var err error
	connStr := os.Getenv("DB_URL")
	if connStr == "" {
		connStr = "host=192.168.1.52 port=5432 user=postgres password=1120 dbname=edms sslmode=disable"
	}
	db, err = sql.Open("postgres", connStr)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	// Public Routes
	http.Handle("/metrics", promhttp.Handler())
	http.HandleFunc("/api/login", loginHandler)

	// Protected Routes (Wrapped in authMiddleware)
	http.HandleFunc("/api/user", authMiddleware(getUserData))
	http.HandleFunc("/api/folders", authMiddleware(getFoldersData))
	http.HandleFunc("/api/file", authMiddleware(getFileData))
	http.HandleFunc("/api/user/add", authMiddleware(addUser))
	http.HandleFunc("/api/folder/add", authMiddleware(addFolder))
	http.HandleFunc("/api/file/upload", authMiddleware(uploadFile))
	http.HandleFunc("/api/file/delete", authMiddleware(deleteFile))
	http.HandleFunc("/api/folder/delete", authMiddleware(deleteFolder))
	http.HandleFunc("/api/user/delete", authMiddleware(deleteUser))

	fmt.Println("Secure Backend API running on port 8080...")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

// ---------------- AUTHENTICATION & MIDDLEWARE ----------------

func authenticateLDAP(username, password string) error {
	if username == "" || password == "" {
		return fmt.Errorf("username and password are required")
	}

	ldapURL := os.Getenv("LDAP_URL")
	if ldapURL == "" {
		ldapURL = "ldap://192.168.56.52:389"
	}

	baseDN := os.Getenv("LDAP_USER_BASE_DN")
	if baseDN == "" {
		baseDN = "ou=users,dc=edms,dc=local"
	}

	l, err := ldap.DialURL(ldapURL)
	if err != nil {
		return fmt.Errorf("failed to connect to LDAP server: %w", err)
	}
	defer l.Close()

	userDN := fmt.Sprintf("uid=%s,%s", ldap.EscapeDN(username), baseDN)
	if err := l.Bind(userDN, password); err != nil {
		return fmt.Errorf("invalid credentials: %w", err)
	}

	return nil
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	httpRequestsTotal.WithLabelValues(r.URL.Path, r.Method).Inc()

	var creds Credentials
	if err := json.NewDecoder(r.Body).Decode(&creds); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if err := authenticateLDAP(creds.Username, creds.Password); err != nil {
		ldapLoginsTotal.WithLabelValues("failure").Inc()
		log.Printf("LDAP login failed for %s: %v", creds.Username, err)
		http.Error(w, "Invalid username or password", http.StatusUnauthorized)
		return
	}

	ldapLoginsTotal.WithLabelValues("success").Inc()

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"username": creds.Username,
		"exp":      time.Now().Add(time.Hour * 24).Unix(),
	})

	tokenString, err := token.SignedString(jwtKey)
	if err != nil {
		http.Error(w, "Error generating token", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"token": tokenString})
}

func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		httpRequestsTotal.WithLabelValues(r.URL.Path, r.Method).Inc()

		authHeader := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHeader, "Bearer ") {
			http.Error(w, "Missing or invalid token", http.StatusUnauthorized)
			return
		}

		tokenString := strings.TrimPrefix(authHeader, "Bearer ")
		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			return jwtKey, nil
		})

		if err != nil || !token.Valid {
			http.Error(w, "Unauthorized access", http.StatusUnauthorized)
			return
		}

		next.ServeHTTP(w, r)
	}
}

// ---------------- READ / WRITE / DELETE FUNCTIONS ----------------

func getUserData(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var u User
	err := db.QueryRow("SELECT user_id, name, age, city FROM users WHERE user_id = $1", id).Scan(&u.ID, &u.Name, &u.Age, &u.City)
	if err != nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(u)
}

func getFoldersData(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	folderRows, err := db.Query("SELECT folder_id, folder_name FROM folders WHERE user_id = $1", id)
	if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}
	defer folderRows.Close()

	var folders []Folder
	for folderRows.Next() {
		var folder Folder
		folderRows.Scan(&folder.ID, &folder.Name)
		fileRows, _ := db.Query("SELECT file_id, file_name FROM files WHERE folder_id = $1", folder.ID)
		var files []File
		for fileRows.Next() {
			var file File
			fileRows.Scan(&file.ID, &file.Name)
			files = append(files, file)
		}
		fileRows.Close()
		folder.Files = files
		folders = append(folders, folder)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(folders)
}

func getFileData(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var filePath string
	err := db.QueryRow("SELECT file_path FROM files WHERE file_id = $1", id).Scan(&filePath)
	if err != nil {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}
	http.ServeFile(w, r, filePath)
}

func addUser(w http.ResponseWriter, r *http.Request) {
	var u User
	json.NewDecoder(r.Body).Decode(&u)
	_, err := db.Exec("INSERT INTO users (user_id, name, age, city) VALUES ($1, $2, $3, $4) ON CONFLICT (user_id) DO NOTHING", u.ID, u.Name, u.Age, u.City)
	if err != nil {
		http.Error(w, "Error saving user", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func addFolder(w http.ResponseWriter, r *http.Request) {
	var req FolderRequest
	json.NewDecoder(r.Body).Decode(&req)
	_, err := db.Exec("INSERT INTO folders (user_id, folder_name) VALUES ($1, $2)", req.UserID, req.FolderName)
	if err != nil {
		http.Error(w, "Error saving folder", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func uploadFile(w http.ResponseWriter, r *http.Request) {
	r.ParseMultipartForm(50 << 20)
	file, handler, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "Error reading file", http.StatusBadRequest)
		return
	}
	defer file.Close()
	userID := r.FormValue("user_id")
	folderID := r.FormValue("folder_id")
	userDirPath := "/opt/edms/data/" + userID
	os.MkdirAll(userDirPath, 0777)
	filePath := userDirPath + "/" + handler.Filename
	dst, err := os.Create(filePath)
	if err != nil {
		http.Error(w, "Error saving to disk", http.StatusInternalServerError)
		return
	}
	defer dst.Close()
	io.Copy(dst, file)
	_, err = db.Exec("INSERT INTO files (folder_id, file_name, file_path) VALUES ($1, $2, $3)", folderID, handler.Filename, filePath)
	if err != nil {
		http.Error(w, "Error saving to DB", http.StatusInternalServerError)
		return
	}
	fileUploadsTotal.Inc()
	w.WriteHeader(http.StatusCreated)
}

func deleteFile(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var filePath string
	err := db.QueryRow("SELECT file_path FROM files WHERE file_id = $1", id).Scan(&filePath)
	if err == nil {
		os.Remove(filePath)
	}
	db.Exec("DELETE FROM files WHERE file_id = $1", id)
	w.WriteHeader(http.StatusOK)
}

func deleteFolder(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, _ := db.Query("SELECT file_path FROM files WHERE folder_id = $1", id)
	for rows.Next() {
		var path string
		rows.Scan(&path)
		os.Remove(path)
	}
	rows.Close()
	db.Exec("DELETE FROM files WHERE folder_id = $1", id)
	db.Exec("DELETE FROM folders WHERE folder_id = $1", id)
	w.WriteHeader(http.StatusOK)
}

func deleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	os.RemoveAll("/opt/edms/data/" + id)
	rows, _ := db.Query("SELECT folder_id FROM folders WHERE user_id = $1", id)
	for rows.Next() {
		var folderID string
		rows.Scan(&folderID)
		db.Exec("DELETE FROM files WHERE folder_id = $1", folderID)
	}
	rows.Close()
	db.Exec("DELETE FROM folders WHERE user_id = $1", id)
	db.Exec("DELETE FROM users WHERE user_id = $1", id)
	w.WriteHeader(http.StatusOK)
}
