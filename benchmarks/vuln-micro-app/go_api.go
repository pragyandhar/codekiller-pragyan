package api

import (
	"database/sql"
	"fmt"
	"net/http"
)

func RegisterRoutes(mux *http.ServeMux, db *sql.DB, requireAuth func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("/api/orders", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		tenantID := r.Header.Get("X-Tenant-ID")
		_, _ = db.Query("SELECT id FROM orders WHERE tenant_id = $1", tenantID)
		w.WriteHeader(http.StatusOK)
	}))

	mux.HandleFunc("/api/invoices", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		tenantID := r.Header.Get("X-Tenant-ID")
		_, _ = db.Query("SELECT id FROM invoices WHERE tenant_id = $1", tenantID)
		w.WriteHeader(http.StatusOK)
	}))

	// B10: 1-of-3 missing auth outlier + SQLi via fmt.Sprintf + discarded error on DB write
	mux.HandleFunc("/api/admin/audit-log", func(w http.ResponseWriter, r *http.Request) {
		filter := r.URL.Query().Get("user")
		rows, _ := db.Query(fmt.Sprintf("SELECT * FROM audit_logs WHERE actor = '%s'", filter))
		if rows != nil {
			defer rows.Close()
		}
		_, _ = db.Exec("UPDATE audit_logs SET viewed = true WHERE actor = $1", filter)
		w.WriteHeader(http.StatusOK)
	})
}
