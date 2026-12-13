package handler

import (
	"crypto/sha256"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/Tencent/WeKnora/internal/handler/dto"
	"github.com/gin-gonic/gin"
)

// Pending authorizations stay in this process only. A restart, an expired
// authorization or a different process requires starting a new login.
type pendingOIDC struct {
	code, state string
	proof       [32]byte
	deadline    time.Time
	timer       *time.Timer
}
type oidcContinuations struct {
	mu      sync.Mutex
	entries map[string]*pendingOIDC
}

func (q *oidcContinuations) stage(key string, item *pendingOIDC) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.entries == nil {
		q.entries = make(map[string]*pendingOIDC)
	}
	if len(q.entries) >= 256 || q.entries[key] != nil {
		return false
	}
	q.entries[key] = item
	item.timer = time.AfterFunc(time.Until(item.deadline), func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		if q.entries[key] == item {
			delete(q.entries, key)
		}
	})
	return true
}

func (q *oidcContinuations) consume(key, proof string) *pendingOIDC {
	q.mu.Lock()
	defer q.mu.Unlock()
	item := q.entries[key]
	if item == nil || item.proof != sha256.Sum256([]byte(proof)) {
		return nil
	}
	delete(q.entries, key)
	item.timer.Stop()
	if !time.Now().Before(item.deadline) {
		return nil
	}
	return item
}

func (h *AuthHandler) OIDCRedirectCallback(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	path := frontendBaseURLFor(h.configInfo) + "/login"
	state, code := c.Query("state"), c.Query("code")
	if c.Query("error") == "" && len(state) <= 4096 && len(code) > 0 && len(code) <= 2048 {
		decoded, err := decodeOIDCState(state, c.Request)
		if err == nil && decoded.PKCEVerifier != "" && decoded.RedirectURI == oidcCallbackURL(c, h.configInfo) &&
			h.pending.stage(decoded.Nonce, &pendingOIDC{code: code, state: state, proof: sha256.Sum256([]byte(decoded.PKCEVerifier)), deadline: time.Now().Add(45 * time.Second)}) {
			c.Redirect(http.StatusFound, path+"#oidc_pending")
			return
		}
	}
	c.Redirect(http.StatusFound, path+"#oidc_error")
}

// FinishOIDC returns native credentials exclusively in a same-origin POST
// response after checking the original signed state and browser binding again.
func (h *AuthHandler) FinishOIDC(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	uri := oidcCallbackURL(c, h.configInfo)
	target, err := url.Parse(uri)
	if err != nil || target.Scheme != "https" || target.Host == "" ||
		c.GetHeader("Origin") != "https://"+target.Host || c.GetHeader("Sec-Fetch-Site") != "same-origin" ||
		c.GetHeader("X-Login-Continuation") != "1" {
		c.Status(http.StatusForbidden)
		return
	}
	nonce, _ := c.Cookie(oidcNonceCookieName)
	proof, _ := c.Cookie(oidcPKCECookieName)
	item := h.pending.consume(nonce, proof)
	if item == nil {
		c.Status(http.StatusUnauthorized)
		return
	}
	decoded, err := decodeOIDCState(item.state, c.Request)
	c.SetSameSite(http.SameSiteLaxMode)
	for _, name := range []string{oidcNonceCookieName, oidcPKCECookieName} {
		c.SetCookie(name, "", -1, "/", "", true, true)
	}
	if err != nil || decoded.RedirectURI != uri || decoded.PKCEVerifier == "" {
		c.Status(http.StatusUnauthorized)
		return
	}
	ctx := c.Request.Context()
	resp, err := h.userService.LoginWithOIDC(ctx, item.code, uri, h.resolveDefaultTenantMode(ctx), decoded.PKCEVerifier)
	if err != nil || resp == nil || !resp.Success {
		c.Status(http.StatusUnauthorized)
		return
	}
	c.JSON(http.StatusOK, dto.NewAuthOIDCCallbackResponse(resp))
}
