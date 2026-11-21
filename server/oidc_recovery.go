package server

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// RebindOIDCIdentity replaces an existing binding after the operator has
// independently confirmed the account's new subject with the identity provider.
func RebindOIDCIdentity(dataDir, issuer, email, newSubject string) error {
	parsed, err := url.Parse(issuer)
	if err != nil || !oidcHTTPSURL(parsed) || parsed.RawQuery != "" || parsed.ForceQuery ||
		strings.TrimSpace(newSubject) == "" || len(newSubject) > 255 {
		return errors.New("an HTTPS issuer and a valid new subject are required")
	}
	path := filepath.Join(dataDir, DBFile)
	if _, err := os.Stat(path); err != nil {
		return err
	}
	db, err := openDB(path)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var user, current string
	err = tx.QueryRow(`SELECT i.user_id, i.subject FROM oidc_identities i
		JOIN users u ON u.id = i.user_id WHERE i.issuer = ? AND u.email = ?`,
		issuer, strings.ToLower(strings.TrimSpace(email))).Scan(&user, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("no existing identity for this issuer and account")
	}
	if err != nil || current == newSubject {
		return err
	}
	var inUse int
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM oidc_identities WHERE issuer = ? AND subject = ?)`,
		issuer, newSubject).Scan(&inUse); err != nil {
		return err
	}
	if inUse != 0 {
		return errors.New("the new subject already belongs to another account")
	}
	if _, err := tx.Exec(`UPDATE oidc_identities SET subject = ? WHERE issuer = ? AND user_id = ?`,
		newSubject, issuer, user); err != nil {
		return fmt.Errorf("update identity: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ?`, user); err != nil {
		return fmt.Errorf("revoke account sessions: %w", err)
	}
	return tx.Commit()
}
