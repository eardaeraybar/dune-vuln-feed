package web

import (
	"errors"
	"net/http"

	"dune/internal/account"
)

// Admin user management. One-time passwords are shown once, in the POST
// response (never in a URL or log), and must be changed at first sign-in.

func (s Server) adminUserCreate(w http.ResponseWriter, r *http.Request) {
	role := "user"
	if r.PostFormValue("admin") == "1" {
		role = "admin"
	}
	name, _ := account.NormalizeUsername(r.PostFormValue("username"))
	pw, err := s.writerAccounts().CreateUser(r.Context(), r.PostFormValue("username"), role)
	if err != nil {
		s.renderAdmin(w, r, http.StatusBadRequest, sentence(err.Error()))
		return
	}
	s.renderAdminSecret(w, r, "User "+name+" created.", name, pw)
}

func (s Server) adminUserAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	acc := s.writerAccounts()
	name := r.PostFormValue("username")
	self := name == state(r).session.User.Username
	var err error
	var flash string
	switch r.PostFormValue("action") {
	case "reset":
		var pw string
		if pw, err = acc.ResetPassword(ctx, name); err == nil {
			s.renderAdminSecret(w, r, "New one-time password for "+name+".", name, pw)
			return
		}
	case "disable":
		if self {
			err = errors.New("you cannot disable your own account")
		} else if err = s.keepAnAdmin(r, name); err == nil {
			err, flash = acc.SetDisabled(ctx, name, true), name+" disabled and signed out."
		}
	case "delete":
		// First step: ask for confirmation on the page (no JS dialog).
		if self {
			err = errors.New("you cannot delete your own account")
			break
		}
		s.renderAdminWith(w, r, http.StatusOK, "", map[string]any{"ConfirmDelete": name})
		return
	case "delete-confirm":
		if self {
			err = errors.New("you cannot delete your own account")
		} else {
			_, err = acc.DeleteUser(ctx, name)
			flash = name + " deleted."
		}
	case "enable":
		err, flash = acc.SetDisabled(ctx, name, false), name+" enabled."
	case "make-admin":
		err, flash = acc.SetUserRole(ctx, name, "admin"), name+" is now an admin."
	case "make-user":
		if self {
			err = errors.New("you cannot remove your own admin role")
		} else if err = s.keepAnAdmin(r, name); err == nil {
			err, flash = acc.SetUserRole(ctx, name, "user"), name+" is no longer an admin."
		}
	default:
		err = errors.New("unknown action")
	}
	if errors.Is(err, account.ErrNotFound) {
		err = errors.New("no such user")
	}
	if err != nil {
		s.renderAdminWith(w, r, http.StatusBadRequest, "", map[string]any{"FlashError": sentence(err.Error())})
		return
	}
	s.renderAdmin(w, r, http.StatusOK, flash)
}

// keepAnAdmin refuses to disable or demote the last active admin.
func (s Server) keepAnAdmin(r *http.Request, name string) error {
	for _, u := range s.users(r) {
		if u.Username == name && u.Role == "admin" && !u.Disabled {
			if n, err := s.Accounts.ActiveAdmins(r.Context()); err != nil || n <= 1 {
				return errors.New("keep at least one active admin")
			}
		}
	}
	return nil
}

func (s Server) users(r *http.Request) []account.UserInfo {
	u, _ := s.Accounts.ListUsers(r.Context())
	return u
}

func (s Server) writerAccounts() account.Store { return s.Accounts }

func (s Server) renderAdminSecret(w http.ResponseWriter, r *http.Request, flash, name, pw string) {
	s.renderAdminWith(w, r, http.StatusOK, flash, map[string]any{"SecretUser": name, "SecretPassword": pw})
}
