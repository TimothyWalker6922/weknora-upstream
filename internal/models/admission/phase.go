package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Tencent/WeKnora/internal/types"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const Managed = true

var Denied = errors.New("model phase unavailable")

type taskKey struct{}

type lifecycle struct {
	run string
	mu  sync.Mutex
	seq uint64
}

func WithRun(ctx context.Context, run string) context.Context {
	return context.WithValue(ctx, taskKey{}, &lifecycle{run: run})
}

type Model struct{ ID, Name string }

func (m Model) GetModelID() string   { return m.ID }
func (m Model) GetModelName() string { return m.Name }

type Result struct {
	Content, State string
	Vectors        []struct{ Values []float32 }
	Results        []struct {
		Index int
		Score float64 `json:"relevance_score"`
	}
}

func (m Model) Call(ctx context.Context, op string, input any) (Result, error) {
	owner, _ := ctx.Value(types.UserIDContextKey).(string)
	tenant, _ := ctx.Value(types.TenantIDContextKey).(uint64)
	life, _ := ctx.Value(taskKey{}).(*lifecycle)
	if life == nil {
		return Result{}, Denied
	}
	life.mu.Lock()
	defer life.mu.Unlock()
	task := life.run
	if owner == "" || tenant == 0 || task == "" || m.ID == "" {
		return Result{}, Denied
	}
	var id [16]byte
	life.seq++
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d:%s:%d:%s:%d", tenant, owner, len(task), task, life.seq)))
	copy(id[:], sum[:16])
	id[6] = id[6]&15 | 64
	id[8] = id[8]&63 | 128
	body, err := json.Marshal(map[string]any{"id": fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]), "task": task, "tenant": strconv.FormatUint(tenant, 10), "owner": owner, "model": m.ID, "operation": op, "input": input})
	if err != nil || len(body) > 18<<20 {
		return Result{}, Denied
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://compute/phase", bytes.NewReader(body))
	if err != nil {
		return Result{}, Denied
	}
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}}
	res, err := client.Do(req)
	if err != nil {
		return Result{}, Denied
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return Result{}, Denied
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 18<<20+1))
	var out Result
	if err != nil || len(raw) > 18<<20 || json.Unmarshal(raw, &out) != nil || out.State != "completed" {
		return Result{}, Denied
	}
	return out, nil
}

var socket = "/run/haizhubuddy/phase.sock"
